//! S4.13 slice 5b through the real handler (`session::respond`): `PATCH /v1/system/nodes/{node_id}/resource-ownership`
//! (SEAM-17 §3.12, SEAM-26 §3.26) over the agent's in-memory registry (the M0 baseline). DENY: node.read-only and
//! node.operator are 403 and change nothing; a stale `If-Match` is 412; no `If-Match` 428, no key 400; another body
//! under a used key is the reuse conflict; the planned changes are 501. ALLOW: node.admin with `If-Match` and
//! `Idempotency-Key` assigns a function and delegates `use` on it to nv-stx, the GET then shows the delegation, the SCC
//! view carries it, a replay returns the same answer, and each change that moved the registry was pushed once.

use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_mgmt_api::health::get_request;
use nv_stx_mgmt_api::ownership::resource_ownership_path;
use nv_stx_mgmt_api::scc;
use nv_stx_platform::ownership::{Registry, RegistryGuard, m0_baseline};

use super::*;

const ASSIGN: &str = r#"{"change":"assign","kind":"network-function","resource":"fn/0000:03:00.0","owner":"platform-os"}"#;
const DELEGATE: &str =
    r#"{"change":"delegate","resource":"fn/0000:03:00.0","grantee":"nv-stx","rights":"use"}"#;

/// Counts the pushes a change asked for.
#[derive(Default)]
struct Pushes(AtomicUsize);

impl crate::mgmt::resource_ownership::OwnershipPush for Pushes {
    fn ownership_changed(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A host for node `n` with the M0 baseline registry, `profile` (none: no topology source) and a counting push.
fn host(
    d: &Path,
    n: u8,
    profile: Option<nv_stx_package::DeploymentProfile>,
) -> (Arc<ClaimHost>, Arc<RegistryGuard>, Arc<Pushes>) {
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(d, *node(n).as_bytes()).unwrap(),
    ));
    let registry = Arc::new(RegistryGuard::new(Registry::with_records(m0_baseline())));
    let pushes = Arc::new(Pushes::default());
    let topology = profile.map(|p| local::NodeTopologySource {
        deployment_profile: p,
        ..super::topology_source(true, true, true, true)
    });
    let h = Arc::new(
        ClaimHost::open(j, node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_ownership(Some(Arc::clone(&registry)))
            .with_topology(topology)
            .with_ownership_push(Some(
                Arc::clone(&pushes) as Arc<dyn crate::mgmt::resource_ownership::OwnershipPush>
            )),
    );
    (h, registry, pushes)
}

/// The PATCH as `bearer`, with `if_match` and `key` when given.
fn patch(n: u8, bearer: &str, if_match: Option<&str>, key: Option<&str>, body: &str) -> Vec<u8> {
    let path = resource_ownership_path(&node(n).to_text());
    let im = if_match.map_or_else(String::new, |t| format!("if-match: {t}\r\n"));
    let k = key.map_or_else(String::new, |k| format!("idempotency-key: {k}\r\n"));
    format!(
        "PATCH {path} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n{im}{k}\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// DENY: node.read-only and node.operator are refused 403 `AUZ_DENIED` with a valid `If-Match` and key, and nothing
/// changes or is pushed. ALLOW (same host): node.admin's change goes through.
#[test]
fn s413_the_ownership_patch_is_node_admin_only() {
    let d = tmp("s413-own-roles");
    let (h, registry, pushes) = host(&d.0, 61, Some(nv_stx_package::DeploymentProfile::Bluefield));
    claim(&h, "admin");
    let admin = format!("Bearer {}", login(&h, "admin"));
    let (_, read_only) = new_account_session(&h, &admin, 950, "ro", r#"["node.read-only"]"#);
    let (_, operator) = new_account_session(&h, &admin, 951, "op", r#"["node.operator"]"#);
    for (who, bearer) in [("node.read-only", &read_only), ("node.operator", &operator)] {
        let (status, _, body) = ask(
            &h,
            &patch(
                61,
                bearer,
                Some("\"1\""),
                Some("ik_s413deny000000000000001"),
                ASSIGN,
            ),
        );
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{who}: {body}"
        );
    }
    assert_eq!(
        registry.snapshot().registry_generation,
        1,
        "nothing changed"
    );
    assert_eq!(pushes.0.load(Ordering::SeqCst), 0, "nothing pushed");
    let (status, head, body) = ask(
        &h,
        &patch(
            61,
            &admin,
            Some("\"1\""),
            Some("ik_s413allow00000000000001"),
            ASSIGN,
        ),
    );
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"2\"\r\n"), "{head}");
    assert_eq!(pushes.0.load(Ordering::SeqCst), 1);
}

/// ALLOW: assign then delegate `use` to nv-stx, each with the GET's ETag as `If-Match`; the GET shows the delegation and
/// the SCC view storage gets carries it as `Use`. A replay answers the same, a stale `If-Match` is 412, and the missing
/// headers are 428 and 400.
#[test]
fn s413_node_admin_assigns_and_delegates_and_the_get_shows_it() {
    let d = tmp("s413-own-allow");
    let (h, registry, pushes) = host(&d.0, 62, Some(nv_stx_package::DeploymentProfile::Bluefield));
    claim(&h, "admin");
    let token = login(&h, "admin");
    let admin = format!("Bearer {token}");
    let (status, _, body) = ask(
        &h,
        &patch(
            62,
            &admin,
            Some("\"1\""),
            Some("ik_s413assign000000000001"),
            ASSIGN,
        ),
    );
    assert_eq!(status, 200, "{body}");
    let (status, head, delegated) = ask(
        &h,
        &patch(
            62,
            &admin,
            Some("\"2\""),
            Some("ik_s413delegate0000000001"),
            DELEGATE,
        ),
    );
    assert_eq!(status, 200, "{delegated}");
    assert!(head.contains("etag: \"3\"\r\n"), "{head}");
    assert_eq!(pushes.0.load(Ordering::SeqCst), 2);

    // the GET shows the delegation, with the same view and tag the PATCH answered
    let path = resource_ownership_path(&node(62).to_text());
    let get = get_request(&path, "node:7443", Some(&token), "nv-stxctl/test").unwrap();
    let (status, head, body) = ask(&h, get.as_bytes());
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"3\"\r\n"), "{head}");
    assert_eq!(json(&body), json(&delegated));
    let records = json(&body)["records"].clone();
    let function = records
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["resource"] == "fn/0000:03:00.0")
        .cloned()
        .unwrap();
    assert_eq!(
        function,
        serde_json::json!({
            "kind": "network-function",
            "resource": "fn/0000:03:00.0",
            "generation": "2",
            "state": "assigned",
            "owner_id": "3",
            "delegations": [{"delegate_id": "1", "rights": "use", "active": true}]
        })
    );
    // the view storage gets: the baseline's clock observe and the function's use, with the delegation's id and version
    let view = crate::mgmt::resource_ownership::scc_view(&registry.snapshot()).unwrap();
    assert_eq!(view.registry_generation, 3);
    let e = view
        .entries
        .iter()
        .find(|e| e.resource == b"fn/0000:03:00.0")
        .unwrap();
    assert_eq!(
        (
            e.kind,
            e.owner,
            e.generation,
            e.delegation_id,
            e.delegation_version,
            e.rights,
            e.state
        ),
        (0x0020, 3, 2, 2, 1, scc::RIGHTS_USE, scc::STATE_ACTIVE)
    );

    // a replay of the delegate (same key, same If-Match and body) answers the same, marked replayed, and changes nothing
    let (status, head, replayed) = ask(
        &h,
        &patch(
            62,
            &admin,
            Some("\"2\""),
            Some("ik_s413delegate0000000001"),
            DELEGATE,
        ),
    );
    assert_eq!(status, 200, "{replayed}");
    assert!(head.contains("idempotent-replayed: true\r\n"), "{head}");
    assert!(head.contains("etag: \"3\"\r\n"), "{head}");
    assert_eq!(replayed, delegated);
    assert_eq!(registry.snapshot().registry_generation, 3);
    assert_eq!(
        pushes.0.load(Ordering::SeqCst),
        2,
        "a replay pushes nothing"
    );

    // DENY: a stale If-Match (the generation before the delegate) under a new key
    let (status, _, body) = ask(
        &h,
        &patch(
            62,
            &admin,
            Some("\"2\""),
            Some("ik_s413stale0000000000001"),
            ASSIGN,
        ),
    );
    assert_eq!(
        (status, detail(&body)),
        (412, "ERR_REVISION_CONFLICT".to_owned()),
        "{body}"
    );
    // DENY: another body under a used key
    let (_, _, body) = ask(
        &h,
        &patch(
            62,
            &admin,
            Some("\"2\""),
            Some("ik_s413delegate0000000001"),
            ASSIGN,
        ),
    );
    assert_eq!(detail(&body), "ERR_IDEMPOTENCY_KEY_REUSED", "{body}");
    // DENY: no If-Match, no key
    let (status, _, body) = ask(
        &h,
        &patch(62, &admin, None, Some("ik_s413noifmatch000000001"), ASSIGN),
    );
    assert_eq!(
        (status, detail(&body)),
        (428, "ERR_PRECONDITION_REQUIRED".to_owned()),
        "{body}"
    );
    let (status, _, body) = ask(&h, &patch(62, &admin, Some("\"3\""), None, ASSIGN));
    assert_eq!(
        (status, detail(&body)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned()),
        "{body}"
    );
    assert_eq!(
        registry.snapshot().registry_generation,
        3,
        "no refusal changed anything"
    );
}

/// The planned changes (revoke, release, transfer, resolve, the allocate right) are 501 `ERR_FEATURE_PLANNED`; a
/// second owner is refused by the registry; a non-function selector, a kind that is not the selector's and a generic
/// host are refused; no topology source is 503. None of them changes the registry.
#[test]
fn s413_the_ownership_patch_refuses_what_it_does_not_serve() {
    let d = tmp("s413-own-refuse");
    let (h, registry, _) = host(&d.0, 63, Some(nv_stx_package::DeploymentProfile::Bluefield));
    claim(&h, "admin");
    let admin = format!("Bearer {}", login(&h, "admin"));
    let (status, _, body) = ask(
        &h,
        &patch(
            63,
            &admin,
            Some("\"1\""),
            Some("ik_s413r00000000000000001"),
            ASSIGN,
        ),
    );
    assert_eq!(status, 200, "{body}");
    let cases: [(&str, u16, &str); 8] = [
        (
            r#"{"change":"revoke","resource":"fn/0000:03:00.0"}"#,
            501,
            "ERR_FEATURE_PLANNED",
        ),
        (r#"{"change":"release"}"#, 501, "ERR_FEATURE_PLANNED"),
        (r#"{"change":"transfer"}"#, 501, "ERR_FEATURE_PLANNED"),
        (r#"{"change":"resolve"}"#, 501, "ERR_FEATURE_PLANNED"),
        (
            r#"{"change":"delegate","resource":"fn/0000:03:00.0","grantee":"nv-stx","rights":"allocate:4"}"#,
            501,
            "ERR_FEATURE_PLANNED",
        ),
        (
            r#"{"change":"assign","kind":"network-function","resource":"fn/0000:03:00.0","owner":"nv-stx"}"#,
            0,
            "ERR_FAILED_PREREQUISITE",
        ),
        (
            r#"{"change":"assign","kind":"writable-disk","resource":"nvme1n1","owner":"nv-stx"}"#,
            0,
            "MGT_FIELD_INVALID",
        ),
        (
            r#"{"change":"assign","kind":"sub-function","resource":"fn/0000:03:00.1","owner":"nv-stx"}"#,
            0,
            "MGT_FIELD_INVALID",
        ),
    ];
    for (i, (body, want_status, want)) in cases.into_iter().enumerate() {
        let key = format!("ik_s413case{i:014}");
        let (status, _, answer) = ask(&h, &patch(63, &admin, Some("\"2\""), Some(&key), body));
        assert_eq!(detail(&answer), want, "{body}: {answer}");
        if want_status != 0 {
            assert_eq!(status, want_status, "{body}: {answer}");
        }
    }
    assert_eq!(
        registry.snapshot().registry_generation,
        2,
        "no refusal changed anything"
    );

    // the function kinds are the bluefield profile's: a generic host is unsupported, no topology source 503
    for (n, profile, want) in [
        (
            64,
            Some(nv_stx_package::DeploymentProfile::GenericHost),
            "ERR_UNSUPPORTED",
        ),
        (65, None, "ERR_DEPENDENCY_UNAVAILABLE"),
    ] {
        let d = tmp(&format!("s413-own-profile-{n}"));
        let (h, registry, _) = host(&d.0, n, profile);
        claim(&h, "admin");
        let admin = format!("Bearer {}", login(&h, "admin"));
        let (_, _, body) = ask(
            &h,
            &patch(
                n,
                &admin,
                Some("\"1\""),
                Some("ik_s413profile00000000001"),
                ASSIGN,
            ),
        );
        assert_eq!(detail(&body), want, "{body}");
        assert_eq!(registry.snapshot().registry_generation, 1);
    }
}
