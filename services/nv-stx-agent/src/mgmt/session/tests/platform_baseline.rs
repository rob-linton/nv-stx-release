//! S1.6 task 5 through the real handler (`session::respond`): `GET /v1/system/nodes/{node_id}/platform-baseline`
//! (SEAM-26 §3.10, §3.26 view v1; the SEAM-26 owner's ruling of 16 November 2026) over the baseline of the preset the
//! core package ships. Every DENY is paired with an ALLOW on the same host: no session is 401; the claim's restricted
//! session and a full session of an account with no node role are 403; another node's ID is the concealed 404. ALLOW:
//! node.admin, node.operator and node.read-only. No preset baseline held, or a preset without a budget, is 503, never
//! an empty 200.

use nv_stx_config::preset::ResourcePreset;
use nv_stx_mgmt_api::platform_baseline::{AdmittedPresetBaseline, platform_baseline_path};

use super::g1::{ctl, gated};
use super::*;

/// The budgeted preset the core package ships for the fsp01 BF3 (SEAM-19 §3.8).
const DEV_COMBINED: &str =
    include_str!("../../../../../../packaging/core/share/presets/dev-combined-bf3-b3220@2.json");
/// The unbudgeted empty-core preset the core package ships: it has no `platform_baseline`.
const EMPTY_CORE: &str =
    include_str!("../../../../../../packaging/core/share/presets/empty-core@2.json");

fn held(preset: &str) -> Option<AdmittedPresetBaseline> {
    AdmittedPresetBaseline::from_preset(&ResourcePreset::from_json(preset).unwrap())
}

fn host(
    j: &Arc<Mutex<dyn Journal>>,
    n: u8,
    baseline: Option<AdmittedPresetBaseline>,
) -> Arc<ClaimHost> {
    Arc::new(
        ClaimHost::open(Arc::clone(j), node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_platform_baseline(baseline),
    )
}

fn journal(d: &Path, n: u8) -> Arc<Mutex<dyn Journal>> {
    Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), *node(n).as_bytes()).unwrap(),
    ))
}

/// `GET /v1/system/nodes/{node_id}/platform-baseline`. DENY: no session 401; the restricted claim session and a full
/// session of an account with no node role 403 `AUZ_DENIED`, with no body word of the view; another node's ID, `nd_`
/// and `x` the concealed 404, body-equal to an unknown route's. ALLOW: node.admin, node.operator and node.read-only on
/// this node's own ID get the shipped preset's baseline field for field, `declaration` and `coexistence_report`
/// present and null, with `Cache-Control: no-store` and no ETag.
#[test]
fn platform_baseline_is_self_only_and_serves_the_preset_baseline() {
    let d = tmp("pb-allow");
    let j = journal(&d.0, 100);
    let baseline = held(DEV_COMBINED);
    assert!(
        baseline.is_some(),
        "harness: the shipped preset is budgeted"
    );
    let open = || host(&j, 100, baseline.clone());
    let g = gated(&j, &open);
    let own = node(100).to_text();
    let path = platform_baseline_path(&own);
    // two more accounts on the same journal: one holding no node role, one node.operator
    seed_account(&j, "viewer", &[], 0x74);
    seed_account(&j, "operator", &["node.operator"], 0x76);
    let h2 = open();
    let viewer = login(&h2, "viewer");
    let operator = login(&h2, "operator");

    // DENY: no session
    let (status, _, body) = ask(&g.h, &ctl(&path, None));
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned()),
        "{body}"
    );
    // DENY: the restricted claim session and a session holding none of the row's roles
    for (h, t, who) in [
        (&g.first, &g.restricted, "the restricted session"),
        (&h2, &viewer, "an account with no node role"),
    ] {
        let (status, _, body) = ask(h, &ctl(&path, Some(t)));
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{who}: {body}"
        );
        assert!(!body.contains("ovs-vswitchd"), "{who}: {body}");
    }
    // DENY: another node's ID and a malformed one are the concealed 404, body-equal to an unknown route's
    let (_, _, unknown) = ask(&g.h, &ctl("/v1/system/no-such-route", Some(&g.admin)));
    for other in [node(101).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&g.admin, &g.reader] {
            let (status, _, body) = ask(&g.h, &ctl(&platform_baseline_path(&other), Some(t)));
            assert_eq!(status, 404, "{other}: {body}");
            assert_eq!(without_request_id(&body), without_request_id(&unknown));
        }
    }

    // ALLOW: the literal wire form, written here from the shipped preset file, independently of the view type
    let want = serde_json::json!({
        "node_id": own,
        "source": "preset",
        "preset_id": "dev-combined-bf3-b3220@2",
        "declaration": null,
        "preset_baseline": {
            "memory_bytes": "4294967296",
            "reserved_cpus": "0-1",
            "services": ["ovs-vswitchd", "kubelet", "doca-telemetry-service", "dmsd"]
        },
        "coexistence_report": null
    });
    for (h, t, who) in [
        (&g.h, &g.admin, "node.admin"),
        (&g.h, &g.reader, "node.read-only"),
        (&h2, &operator, "node.operator"),
    ] {
        let (status, head, body) = ask(h, &ctl(&path, Some(t)));
        assert_eq!(status, 200, "{who}: {body}");
        assert!(head.contains("content-type: application/json"), "{head}");
        assert!(head.contains("cache-control: no-store"), "{head}");
        assert!(!head.to_ascii_lowercase().contains("etag"), "{head}");
        let v = json(&body);
        assert_eq!(v, want, "{who}");
        // explicit nulls, never omitted
        for m in ["declaration", "coexistence_report"] {
            assert!(
                v.get(m).is_some_and(serde_json::Value::is_null),
                "{who}: {m}"
            );
        }
    }
}

/// SEAM-17 INV-MGT-04: no preset baseline held, and the shipped empty-core preset (no budget, so no
/// `platform_baseline`), are each 503 `ERR_DEPENDENCY_UNAVAILABLE` for node.admin, never a 200; the ALLOW half is the
/// same host shape holding the budgeted preset's baseline.
#[test]
fn platform_baseline_is_503_without_a_preset_baseline() {
    let d = tmp("pb-503");
    assert_eq!(held(EMPTY_CORE), None, "harness: empty-core has no budget");
    for ((what, baseline), n) in [
        ("no preset baseline held", None),
        ("an unbudgeted preset", held(EMPTY_CORE)),
        ("a budgeted preset", held(DEV_COMBINED)),
    ]
    .into_iter()
    .zip(110u8..)
    {
        let j = journal(&d.0.join(format!("{n}")), n);
        let g = gated(&j, &|| host(&j, n, baseline.clone()));
        let (status, _, body) = ask(
            &g.h,
            &ctl(&platform_baseline_path(&node(n).to_text()), Some(&g.admin)),
        );
        if baseline.is_some() {
            assert_eq!(status, 200, "{what}: {body}");
            assert_eq!(json(&body)["preset_id"], "dev-combined-bf3-b3220@2");
        } else {
            assert_eq!(
                (status, detail(&body)),
                (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
                "{what}: {body}"
            );
            assert!(
                json(&body).get("preset_baseline").is_none(),
                "{what}: {body}"
            );
        }
    }
}
