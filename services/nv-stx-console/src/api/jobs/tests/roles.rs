//! WP-D3-29 task 6 (t6b): role eligibility of a deployment job's targets and role selectors (SEAM-23 §3.18.1, INV-CON-45;
//! nv-stx3's owner rulings RE-1..RE-7 of 10 November 2026). Each DENY has its ALLOW beside it.
//!
//! - RE-2: [`roles_for`] classifies every `ArtifactKind` as the ruling's table says (an independent literal here).
//! - RE-3: a card that reported a role-assignment source and no role that may execute the kind is excluded
//!   `role_ineligible` from a group request, and refuses a one-card request `CON_TARGET_INELIGIBLE` (409) with nothing
//!   recorded; a card with a source and a matching role (`storage` for a plugin) is eligible with no warning; a card
//!   with no source is eligible and listed in `target_warnings` (`roles_unreported`), never in `excluded`; a card that
//!   reports roles with `role_assignment` false is a card with no source (the switch is the explicit field); a
//!   `core_upgrade` job checks no role and warns of none.
//! - RE-4: `targets.roles` selects registered cards with a source and a listed role, after devices and groups, in node
//!   order; an unknown role text is `MGT_FIELD_INVALID` (`targets.roles`) with nothing recorded.
//! - RE-6, RE-7: a device or job record written before the new fields decodes and re-encodes byte-identically.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // a test module; SEAM-01 §3.11

use nv_stx_errors::mgt;
use nv_stx_types::id::DeviceGroupId;

use super::*;
use crate::store::groups::DeviceGroup;
use crate::store::{REC_DEPLOYMENT_JOB, REC_REGISTERED_DEVICE, TargetWarning};

/// A registered card delegating `actions`, with the role facts its last HELLO reported.
fn card(nd: &str, actions: &[&str], state: &str, source: bool, roles: &[&str]) -> RegisteredDevice {
    let mut d = device(nd, actions, state);
    d.role_assignment = source;
    d.observed_roles = roles.iter().map(|r| (*r).to_owned()).collect();
    d.roles_as_of_unix_ms = (source || !roles.is_empty()).then_some(5);
    d
}

fn grouped(mut d: RegisteredDevice, gp: &str) -> Rec {
    d.groups = vec![gp.to_owned()];
    Rec::Device(d)
}

fn group(b: u8) -> (String, Rec) {
    let gp = DeviceGroupId::from_bytes([b; 16]).unwrap().to_text();
    let rec = Rec::Group(DeviceGroup {
        id: gp.clone(),
        name: format!("g-{b}"),
        revision: 1,
        created_unix_ms: 1,
        deleted: false,
    });
    (gp, rec)
}

/// A cached artifact of `kind` (verified PDK precheck) of `tag`.
fn entry(c: &Console, tag: u8, kind: &str) -> CacheEntry {
    let mut e = cache(c, &bytes(tag));
    e.kind = kind.to_owned();
    seed(c, vec![Rec::Cache(e.clone())]);
    e
}

fn request(artifact: &str, action: &str, targets: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(
        &serde_json::json!({"artifact": artifact, "targets": targets, "action": action}),
    )
    .unwrap()
}

fn listed(v: &serde_json::Value, key: &str) -> Vec<(String, String)> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key} is a list: {v}"))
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

/// The `field_errors[0].field_id` of a `MGT_FIELD_INVALID` problem.
fn field_of(a: Answer) -> String {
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

/// RE-2, written here from the ruling's text (not from `roles_for`): which roles may execute each kind.
#[test]
fn roles_for_classifies_every_artifact_kind_as_ruled() {
    let want: [(&str, Option<&[&str]>); 9] = [
        ("core", None),
        ("profile", None),
        ("data-service", Some(&["ingress", "storage"])),
        ("kms-service", Some(&["kms"])),
        ("management-service", Some(&["verifier"])),
        ("provider", Some(&["ingress", "storage"])),
        ("plugin", Some(&["ingress", "storage"])),
        ("native-dependency", Some(&["ingress", "storage"])),
        ("third-party-runtime", Some(&["ingress", "storage"])),
    ];
    assert_eq!(
        ArtifactKind::ALL.len(),
        want.len(),
        "every kind is classified"
    );
    for kind in ArtifactKind::ALL {
        let (_, expect) = want
            .iter()
            .find(|(k, _)| *k == kind.as_str())
            .unwrap_or_else(|| panic!("{kind} has no row"));
        let got = roles_for(kind).map(|rs| {
            let mut v: Vec<&str> = rs.iter().map(|r| r.as_str()).collect();
            v.sort_unstable();
            v
        });
        assert_eq!(got.as_deref(), *expect, "{kind}");
    }
}

/// DENY: a card with a source whose roles cannot execute a plugin (`kms`) is excluded `role_ineligible` from a group
/// (the card with `storage` gets the job, no warning), and refuses a one-card request `CON_TARGET_INELIGIBLE` (409) with
/// nothing recorded. ALLOW: the one-card request for the `storage` card is 201 with no warning.
#[test]
fn a_card_with_a_source_and_no_matching_role_is_excluded_or_refused() {
    let (d, c, admin) = served("jobs-roles-ineligible");
    let (gp, g) = group(0x51);
    let (kms, storage) = (node(0xB1), node(0xB2));
    seed(
        &c,
        vec![
            g,
            grouped(card(&kms, &["packages"], "registered", true, &["kms"]), &gp),
            grouped(
                card(&storage, &["packages"], "registered", true, &["storage"]),
                &gp,
            ),
        ],
    );
    let e = entry(&c, 21, "plugin");

    let v = ok(
        create(
            &c,
            &admin,
            "ik_roles_000000000001",
            &request(&e.artifact, "stage", serde_json::json!({"groups": [gp]})),
        ),
        201,
    );
    assert_eq!(v["targets"], serde_json::json!([storage]));
    assert_eq!(listed(&v, "excluded"), vec![pair(&kms, "role_ineligible")]);
    assert_eq!(listed(&v, "target_warnings"), Vec::new());
    assert_eq!(jobs(&c), 1);

    let code = refused(create(
        &c,
        &admin,
        "ik_roles_000000000002",
        &request(&e.artifact, "stage", serde_json::json!({"devices": [kms]})),
    ));
    assert_eq!(code, con::CON_TARGET_INELIGIBLE);
    assert_eq!(registry::lookup(code).map(http_status_for), Some(409));
    assert_eq!(jobs(&c), 1, "the refused one-card request records nothing");

    let w = ok(
        create(
            &c,
            &admin,
            "ik_roles_000000000003",
            &request(
                &e.artifact,
                "stage",
                serde_json::json!({"devices": [storage]}),
            ),
        ),
        201,
    );
    assert_eq!(w["targets"], serde_json::json!([storage]));
    assert_eq!(listed(&w, "excluded"), Vec::new());
    assert_eq!(listed(&w, "target_warnings"), Vec::new());

    // a kms-service artifact is the other way round: the kms card is eligible, the storage card excluded
    let k = entry(&c, 22, "kms-service");
    let x = ok(
        create(
            &c,
            &admin,
            "ik_roles_000000000004",
            &request(&k.artifact, "stage", serde_json::json!({"groups": [gp]})),
        ),
        201,
    );
    assert_eq!(x["targets"], serde_json::json!([kms]));
    assert_eq!(
        listed(&x, "excluded"),
        vec![pair(&storage, "role_ineligible")]
    );
    // a management-service artifact runs only where the verifier is: neither card reports `verifier`, so both are excluded
    let m = entry(&c, 23, "management-service");
    let code = refused(create(
        &c,
        &admin,
        "ik_roles_000000000005",
        &request(&m.artifact, "stage", serde_json::json!({"groups": [gp]})),
    ));
    assert_eq!(code, con::CON_TARGET_INELIGIBLE);
    assert_eq!(jobs(&c), 3);
    let _ = std::fs::remove_dir_all(&d);
}

/// A card with no role-assignment source stays eligible and is listed in `target_warnings` (`roles_unreported`), never
/// in `excluded`; beside it a card with a source and no matching role is excluded. The record keeps both lists, frozen
/// at create, across a reopen. A card that reports roles with `role_assignment` false is a card with no source: its
/// roles (`kms`, which cannot execute a plugin) never exclude it.
#[test]
fn a_card_without_a_source_is_eligible_with_a_warning_and_reported_roles_alone_are_not_a_source() {
    let (d, c, admin) = served("jobs-roles-unreported");
    let (gp, g) = group(0x52);
    let (silent, kms, claims) = (node(0xC1), node(0xC2), node(0xC3));
    seed(
        &c,
        vec![
            g,
            grouped(card(&silent, &["packages"], "registered", false, &[]), &gp),
            grouped(card(&kms, &["packages"], "registered", true, &["kms"]), &gp),
            // roles reported, no source: never a fact to exclude on (RE-3)
            Rec::Device(card(&claims, &["packages"], "registered", false, &["kms"])),
        ],
    );
    let e = entry(&c, 24, "plugin");

    let v = ok(
        create(
            &c,
            &admin,
            "ik_roles_000000000011",
            &request(&e.artifact, "stage", serde_json::json!({"groups": [gp]})),
        ),
        201,
    );
    assert_eq!(v["targets"], serde_json::json!([silent]));
    assert_eq!(listed(&v, "excluded"), vec![pair(&kms, "role_ineligible")]);
    assert_eq!(
        listed(&v, "target_warnings"),
        vec![pair(&silent, "roles_unreported")]
    );
    let dj = v["deployment_job_id"].as_str().unwrap().to_owned();

    let w = ok(
        create(
            &c,
            &admin,
            "ik_roles_000000000012",
            &request(
                &e.artifact,
                "stage",
                serde_json::json!({"devices": [claims]}),
            ),
        ),
        201,
    );
    assert_eq!(w["targets"], serde_json::json!([claims]));
    assert_eq!(listed(&w, "excluded"), Vec::new());
    assert_eq!(
        listed(&w, "target_warnings"),
        vec![pair(&claims, "roles_unreported")]
    );
    // ... and a role selector never picks it either (the switch is the explicit field)
    let code = refused(create(
        &c,
        &admin,
        "ik_roles_000000000013",
        &request(&e.artifact, "stage", serde_json::json!({"roles": ["kms"]})),
    ));
    // the kms card with a source is selected and excluded (a plugin needs storage or ingress): no eligible card
    assert_eq!(code, con::CON_TARGET_INELIGIBLE);
    assert_eq!(jobs(&c), 2);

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
        job.target_warnings,
        vec![TargetWarning {
            device: silent.clone(),
            reason: "roles_unreported".to_owned()
        }]
    );
    assert_eq!(
        view, before,
        "the view after a reopen is the view before it"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A `core_upgrade` job checks no role: a card with a source and only `kms` and a card with no source both get one,
/// with no exclusion and no warning. So does a `stage` of a `profile` artifact.
#[test]
fn a_core_upgrade_checks_no_role_and_warns_of_none() {
    let (d, c, admin) = served("jobs-roles-core");
    let (kms, silent) = (node(0xD1), node(0xD2));
    seed(
        &c,
        vec![
            Rec::Device(card(
                &kms,
                &["packages", "core_upgrade"],
                "registered",
                true,
                &["kms"],
            )),
            Rec::Device(card(
                &silent,
                &["packages", "core_upgrade"],
                "registered",
                false,
                &[],
            )),
        ],
    );
    let core = entry(&c, 25, "core");
    let profile = entry(&c, 26, "profile");
    for (i, nd) in [&kms, &silent].into_iter().enumerate() {
        let v = ok(
            create(
                &c,
                &admin,
                &format!("ik_roles_00000000002{i}"),
                &request(
                    &core.artifact,
                    "core_upgrade",
                    serde_json::json!({"devices": [nd]}),
                ),
            ),
            201,
        );
        assert_eq!(v["targets"], serde_json::json!([nd]));
        assert_eq!(listed(&v, "excluded"), Vec::new(), "{nd}");
        assert_eq!(listed(&v, "target_warnings"), Vec::new(), "{nd}");
        let p = ok(
            create(
                &c,
                &admin,
                &format!("ik_roles_00000000003{i}"),
                &request(
                    &profile.artifact,
                    "stage",
                    serde_json::json!({"devices": [nd]}),
                ),
            ),
            201,
        );
        assert_eq!(listed(&p, "target_warnings"), Vec::new(), "{nd}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// RE-4: `targets.roles: ["storage"]` selects the registered card with a source and `storage` (not the card that reports
/// `storage` without a source, nor the `ingress` one); resolution order is devices, groups, then role matches by node
/// ID, each card once. An unknown role text is `MGT_FIELD_INVALID` naming `targets.roles`, nothing recorded.
#[test]
fn a_role_selector_picks_cards_with_a_source_and_that_role_and_an_unknown_role_is_refused() {
    let (d, c, admin) = served("jobs-roles-select");
    let (gp, g) = group(0x53);
    // node order follows the byte tags: `revoked_storage` (a source and storage, but revoked) sorts before `storage`
    let (revoked_storage, storage, unsourced, ingress, listed_dev, grouped_dev) = (
        node(0xE1),
        node(0xE2),
        node(0xE3),
        node(0xE4),
        node(0xE5),
        node(0xE6),
    );
    seed(
        &c,
        vec![
            g,
            Rec::Device(card(
                &revoked_storage,
                &["packages"],
                "revoked",
                true,
                &["storage"],
            )),
            Rec::Device(card(
                &storage,
                &["packages"],
                "registered",
                true,
                &["storage"],
            )),
            Rec::Device(card(
                &unsourced,
                &["packages"],
                "registered",
                false,
                &["storage"],
            )),
            Rec::Device(card(
                &ingress,
                &["packages"],
                "registered",
                true,
                &["ingress"],
            )),
            Rec::Device(card(&listed_dev, &["observe"], "registered", false, &[])),
            grouped(
                card(&grouped_dev, &["observe"], "registered", false, &[]),
                &gp,
            ),
        ],
    );
    let e = entry(&c, 27, "plugin");

    let v = ok(
        create(
            &c,
            &admin,
            "ik_roles_000000000041",
            &request(
                &e.artifact,
                "stage",
                serde_json::json!({"roles": ["storage"]}),
            ),
        ),
        201,
    );
    assert_eq!(v["targets"], serde_json::json!([storage]));
    assert_eq!(
        listed(&v, "excluded"),
        vec![pair(&revoked_storage, "target_ineligible")]
    );
    assert_eq!(listed(&v, "target_warnings"), Vec::new());

    // devices, then groups, then role matches by node ID; the storage card named twice is resolved once
    let w = ok(
        create(
            &c,
            &admin,
            "ik_roles_000000000042",
            &request(
                &e.artifact,
                "stage",
                serde_json::json!({"devices": [listed_dev, storage], "groups": [gp], "roles": ["storage"]}),
            ),
        ),
        201,
    );
    assert_eq!(w["targets"], serde_json::json!([storage]));
    assert_eq!(
        listed(&w, "excluded"),
        vec![
            pair(&listed_dev, "action_not_delegated"),
            pair(&grouped_dev, "action_not_delegated"),
            pair(&revoked_storage, "target_ineligible"),
        ]
    );
    // two roles: the union, so two eligible cards (one card per job: ERR_UNSUPPORTED, nothing recorded)
    let code = refused(create(
        &c,
        &admin,
        "ik_roles_000000000043",
        &request(
            &e.artifact,
            "stage",
            serde_json::json!({"roles": ["storage", "ingress"]}),
        ),
    ));
    assert_eq!(code, err::ERR_UNSUPPORTED);
    assert_eq!(jobs(&c), 2);

    for bad in ["Storage", "store", "", "storage "] {
        assert_eq!(
            field_of(create(
                &c,
                &admin,
                "ik_roles_000000000044",
                &request(
                    &e.artifact,
                    "stage",
                    serde_json::json!({"roles": ["storage", bad]})
                ),
            )),
            "targets.roles",
            "{bad:?}"
        );
    }
    assert_eq!(jobs(&c), 2, "an unknown role records nothing");
    let _ = std::fs::remove_dir_all(&d);
}

/// RE-6: a `0xC004` device record written before the role facts decodes with none and re-encodes to the same bytes; a
/// record with them round-trips. RE-7: a `0xC00E` job record without `target_warnings` re-encodes unchanged too.
#[test]
fn device_and_job_records_written_before_the_role_fields_re_encode_byte_identically() {
    let old_device = concat!(
        r#"{"node_id":"nd_00000000000000000000000001","mk_spki_hex":"00","fingerprint":"nvfp1:test","#,
        r#""binding_generation":2,"credential_generation":3,"delegation_revision":4,"#,
        r#""delegated_actions":["observe","packages"],"state":"registered","device_authorization_id":"dz_test","#,
        r#""registered_unix_ms":1762700000000,"credential_chain_der_hex":["30"],"credential_not_after_unix_s":7,"#,
        r#""binding_id":"cb_00000000000000000000000001","groups":["gp_00000000000000000000000001"],"#,
        r#""revision":2,"desired_state_revision_seen":1}"#
    );
    let Some(Rec::Device(dev)) = Rec::decode(REC_REGISTERED_DEVICE, 1, old_device.as_bytes())
    else {
        panic!("{old_device}");
    };
    assert!(dev.observed_roles.is_empty());
    assert!(!dev.role_assignment);
    assert_eq!(dev.roles_as_of_unix_ms, None);
    let (t, ver, again) = Rec::Device(dev.clone()).encode().unwrap();
    assert_eq!((t, ver), (REC_REGISTERED_DEVICE, 1));
    assert_eq!(String::from_utf8(again).unwrap(), old_device);

    let mut with = dev;
    with.observed_roles = vec!["storage".to_owned()];
    with.role_assignment = true;
    with.roles_as_of_unix_ms = Some(9);
    let (_, _, new) = Rec::Device(with.clone()).encode().unwrap();
    let text = String::from_utf8(new.clone()).unwrap();
    assert!(
        text.ends_with(
            r#","observed_roles":["storage"],"role_assignment":true,"roles_as_of_unix_ms":9}"#
        ),
        "{text}"
    );
    assert_eq!(
        Rec::decode(REC_REGISTERED_DEVICE, 1, &new),
        Some(Rec::Device(with))
    );

    let old_job = concat!(
        r#"{"id":"dj_00000000000000000000000001","artifact":"sha256:"#,
        "0000000000000000000000000000000000000000000000000000000000000001",
        r#"","artifact_kind":"plugin","action":"stage","targets":["nd_00000000000000000000000001"],"#,
        r#""desired_generation":1,"state":"created","revision":1,"created_by":"pr_00000000000000000000000001","#,
        r#""created_unix_ms":1762700000000,"idempotency_key":"ik_old_0000000000001","request_sha256":"ab","#,
        r#""excluded":[{"device":"nd_00000000000000000000000002","reason":"target_ineligible"}]}"#
    );
    let Some(Rec::Job(mut j)) = Rec::decode(REC_DEPLOYMENT_JOB, 1, old_job.as_bytes()) else {
        panic!("{old_job}");
    };
    assert!(j.target_warnings.is_empty());
    let (_, _, again) = Rec::Job(j.clone()).encode().unwrap();
    assert_eq!(String::from_utf8(again).unwrap(), old_job);
    j.target_warnings = vec![TargetWarning {
        device: "nd_00000000000000000000000001".to_owned(),
        reason: "roles_unreported".to_owned(),
    }];
    let (_, _, new) = Rec::Job(j.clone()).encode().unwrap();
    let text = String::from_utf8(new.clone()).unwrap();
    assert!(
        text.ends_with(
            r#","target_warnings":[{"device":"nd_00000000000000000000000001","reason":"roles_unreported"}]}"#
        ),
        "{text}"
    );
    assert_eq!(Rec::decode(REC_DEPLOYMENT_JOB, 1, &new), Some(Rec::Job(j)));
}
