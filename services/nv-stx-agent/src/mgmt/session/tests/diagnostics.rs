//! S1.6 task 5 through the real handler (`session::respond`): `GET /v1/system/diagnostics` (SEAM-17 §3.12, the SEAM-17
//! owner's ruling of 16 November 2026, view v1). Every DENY is paired with an ALLOW on the same host: no session is
//! 401; the claim's restricted session and a full `node.read-only` session are 403. ALLOW: node.admin and
//! node.operator get one list whose entries equal what `/services`, `/roles` and `/v1/system/health` serve on the same
//! host, the provider supervisors' states and the storage SCC's presence, with no query sent to storage.

use nv_stx_mgmt_api::diagnostics::DIAGNOSTICS_PATH;
use nv_stx_mgmt_api::discovery::SYSTEM_HEALTH_PATH;
use nv_stx_mgmt_api::node::{roles_path, services_path};

use super::g1::{assert_denied, ctl, gated};
use super::*;
use crate::mgmt::cluster_session::StorageScc;
use crate::mgmt::providers::{ProviderState, ProviderStatus};

fn host(j: &Arc<Mutex<dyn Journal>>, n: u8, scc: Option<Arc<dyn StorageScc>>) -> Arc<ClaimHost> {
    Arc::new(
        ClaimHost::open(Arc::clone(j), node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_provider(ProviderStatus::fixed(ProviderState::Running))
            .with_cp020_provider(ProviderStatus::fixed(ProviderState::Unavailable))
            .with_storage_scc(scc),
    )
}

fn journal(d: &Path, n: u8) -> Arc<Mutex<dyn Journal>> {
    Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), *node(n).as_bytes()).unwrap(),
    ))
}

/// `(kind, name, state, detail)` of each component of a diagnostics body, in body order.
fn rows(v: &serde_json::Value) -> Vec<(String, String, String, Option<String>)> {
    v["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["kind"].as_str().unwrap().to_owned(),
                c["name"].as_str().unwrap().to_owned(),
                c["state"].as_str().unwrap().to_owned(),
                c.get("detail").map(|d| d.as_str().unwrap().to_owned()),
            )
        })
        .collect()
}

/// `GET /v1/system/diagnostics`. DENY: no session 401; the restricted claim session and a `node.read-only` session 403
/// `AUZ_DENIED`, with no body word of the view. ALLOW: node.admin and node.operator get 200 with `Cache-Control:
/// no-store` and no ETag, and the oracle is the other routes on the same host: every `/services` entry is a `service`
/// component (detail its unit), every `/roles` entry a `role` component, every `/v1/system/health` component and
/// dependency a `health` component; CP-023 running, CP-020 unavailable and CP-006 not installed are the `provider`
/// components; the held storage SCC is `connected`, and storage was sent no query.
#[test]
fn diagnostics_needs_a_diagnostics_role_and_lists_what_the_routes_report() {
    let d = tmp("diag-allow");
    let j = journal(&d.0, 120);
    let (scc, queries) = super::discoveries::storage(Arc::new(|_| None));
    let scc: Arc<dyn StorageScc> = scc;
    let open = || host(&j, 120, Some(Arc::clone(&scc)));
    let g = gated(&j, &open);
    seed_account(&j, "operator", &["node.operator"], 0x77);
    let h2 = open();
    let operator = login(&h2, "operator");
    let own = node(120).to_text();

    // DENY: no session, the restricted claim session and node.read-only
    assert_denied(&g, DIAGNOSTICS_PATH, "nv-stx-agent.service");

    // the oracle: the services, roles and health routes on the same host
    let get = |path: &str| {
        let (status, _, body) = ask(&g.h, &ctl(path, Some(&g.admin)));
        assert_eq!(status, 200, "{path}: {body}");
        json(&body)
    };
    let services = get(&services_path(&own));
    let roles = get(&roles_path(&own));
    let health = get(SYSTEM_HEALTH_PATH);
    let s = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap().to_owned();
    let mut want: Vec<(String, String, String, Option<String>)> = Vec::new();
    for x in services["services"].as_array().unwrap() {
        want.push((
            "service".into(),
            s(x, "service"),
            s(x, "state"),
            Some(s(x, "unit")),
        ));
    }
    for r in roles["roles"].as_array().unwrap() {
        assert_eq!(r["assigned"], false, "harness: the empty host's roles");
        want.push(("role".into(), s(r, "role"), "not_assigned".into(), None));
    }
    for c in health["components"].as_array().unwrap() {
        want.push((
            "health".into(),
            s(c, "name"),
            s(c, "status"),
            Some(s(c, "kind")),
        ));
    }
    for dep in health["dependencies"].as_array().unwrap() {
        want.push((
            "health".into(),
            s(dep, "name"),
            s(dep, "status"),
            Some("dependency".into()),
        ));
    }
    // the provider supervisors' states and the SCC presence, written literally
    for (name, state) in [
        ("nv-stx-provider@cp-006", "not_installed"),
        ("nv-stx-provider@cp-020", "unavailable"),
        ("nv-stx-provider@cp-023", "running"),
    ] {
        want.push(("provider".into(), name.into(), state.into(), None));
    }
    want.push(("scc".into(), "storage".into(), "connected".into(), None));
    want.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    assert!(
        want.iter()
            .any(|w| w.0 == "health" && w.1 == "nv-stx-provider@cp-020" && w.2 == "fail"),
        "harness: the down provider fails its health component"
    );

    // ALLOW: node.admin and node.operator
    for (h, t, who) in [
        (&g.h, &g.admin, "node.admin"),
        (&h2, &operator, "node.operator"),
    ] {
        let (status, head, body) = ask(h, &ctl(DIAGNOSTICS_PATH, Some(t)));
        assert_eq!(status, 200, "{who}: {body}");
        assert!(head.contains("content-type: application/json"), "{head}");
        assert!(head.contains("cache-control: no-store"), "{head}");
        assert!(!head.to_ascii_lowercase().contains("etag"), "{head}");
        let v = json(&body);
        assert_eq!(v["node_id"], own.as_str(), "{who}");
        let observed: u64 = v["observed_unix_ms"].as_str().unwrap().parse().unwrap();
        assert!(observed >= 1_762_400_000_000, "{who}: {observed}");
        assert_eq!(rows(&v), want, "{who}");
        assert!(v.get("truncated").is_none(), "{who}: {body}");
    }
    // SEAM-17 INV-MGT-04: presence only, storage was never asked
    assert_eq!(queries.load(Ordering::SeqCst), 0);
}

/// No storage SCC handle held reads `absent` for the SCC component (the agent knows it holds none), with the other
/// components still served; the ALLOW half on a host holding one reads `connected`.
#[test]
fn diagnostics_reports_the_storage_scc_as_absent_or_connected() {
    let d = tmp("diag-scc");
    for (n, held, want) in [(121u8, false, "absent"), (122u8, true, "connected")] {
        let j = journal(&d.0.join(format!("{n}")), n);
        let scc = held.then(|| {
            let (s, _) = super::discoveries::storage(Arc::new(|_| None));
            s as Arc<dyn StorageScc>
        });
        let g = gated(&j, &|| host(&j, n, scc.clone()));
        let (status, _, body) = ask(&g.h, &ctl(DIAGNOSTICS_PATH, Some(&g.admin)));
        assert_eq!(status, 200, "{want}: {body}");
        let r = rows(&json(&body));
        let scc_rows: Vec<_> = r.iter().filter(|x| x.0 == "scc").collect();
        assert_eq!(
            scc_rows,
            [&(
                "scc".to_owned(),
                "storage".to_owned(),
                want.to_owned(),
                None
            )],
            "{body}"
        );
        assert!(r.iter().any(|x| x.0 == "service" && x.1 == "nv-stx-agent"));
        // every source is held on a real host: no source placeholder appears
        for source in ["services", "roles", "health", "providers"] {
            assert!(r.iter().all(|x| x.1 != source), "{source}: {body}");
        }
    }
}
