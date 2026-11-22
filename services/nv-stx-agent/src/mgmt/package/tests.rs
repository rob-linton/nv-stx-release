//! Package upload sessions (SEAM-17 §3.14.2; SEAM-19 §3.15): authorization (deny and allow on one fixture), chunk
//! rules, verification into staging, and SEAM-19 step 6 against the ABIs the agent binary implements.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_package::DeploymentProfile;
use nv_stx_types::id::NodeId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::bootstrap_store::{BootstrapFold, Journal};
use crate::journal::fold;
use crate::journal::layout::{self, Rule};
use crate::journal::store::{BUDGETS, Budgets, Store, audit_dir_of, failpoint};
use crate::lifecycle::facts::installed_host_abis;
use crate::lifecycle::probe::{CpuArch, normalise_cpu_features};
use crate::mgmt::{local, session};

const PW: &str = "correct horse battery staple";
/// The fixtures' reference clock, 2026-11-01T00:00:00Z (SEAM-19 goldens).
const NOW_MS: u64 = 1_793_491_200_000;
const SIGNED_DIGEST: &str =
    "sha256:5f72b7174b00adfd89c1e1bb54df458eeb762772692a331b64f76527ff9c5c96";
const GENERIC_DIGEST: &str =
    "sha256:2a7f490b29a0c619f4a82ced78615b3a54c21e247d75106523c44459b7a452b2";

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-pkg-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    TmpDir(p)
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/formats/fixtures/artifact")
}

fn fixture(name: &str) -> Vec<u8> {
    fs::read(fixtures().join(name)).unwrap()
}

/// `platform-fixture.json` (the BF3 card facts the signed fixture targets).
fn card_facts() -> PlatformFacts {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    PlatformFacts {
        deployment_profile: DeploymentProfile::Bluefield,
        host_class: None,
        triple: "aarch64-unknown-linux-gnu".to_owned(),
        cpu_features: s(&["aes", "crc", "lse", "neon", "sha2"]),
        glibc: "2.39".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-24.04".to_owned(),
        bsp: "BF-BSP-4.16.0".to_owned(),
        doca: Some("3.5.0".to_owned()),
        card: "bf3-b3220".to_owned(),
        // as the agent builds them (facts::admit): the installed host only, so no worker_rpc (EX-D0-07's card)
        installed_abis: installed_host_abis(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    }
}

/// `platform-generic-x86_64-nvme.json`, with the ABIs the agent binary implements.
fn generic_facts() -> PlatformFacts {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    PlatformFacts {
        deployment_profile: DeploymentProfile::GenericHost,
        host_class: Some("generic-x86_64-nvme".to_owned()),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        cpu_features: s(&["aes", "avx2", "sse4.2"]),
        glibc: "2.35".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: installed_host_abis(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    }
}

fn node() -> NodeId {
    let mut b = [0u8; 16];
    b[0] = 0x40;
    b[15] = 9;
    NodeId::from_bytes(b).unwrap()
}

/// A claim host with a packages store under `d`, trusting `policy-fixture.json`, verifying with `facts`.
fn host(d: &Path, facts: PlatformFacts) -> Arc<ClaimHost> {
    host_at(d, facts, NOW_MS)
}

/// [`host`] whose packages store starts at wall clock `wall_ms`. Both share one host journal under `d`, so opening
/// over a `d` an earlier host used, once every `Arc` of that host is dropped, is a restart of the agent.
fn host_at(d: &Path, facts: PlatformFacts, wall_ms: u64) -> Arc<ClaimHost> {
    host_with(d, facts, wall_ms, BUDGETS).0
}

/// [`host_at`] with the journal's shares `budgets`; also returns the journal, which a test compacts as the journal's
/// owner would.
fn host_with(
    d: &Path,
    facts: PlatformFacts,
    wall_ms: u64,
    budgets: Budgets,
) -> (Arc<ClaimHost>, Arc<Mutex<Store>>) {
    let store = Arc::new(Mutex::new(
        Store::open_settled_with(&d.join("journal"), *node().as_bytes(), budgets).unwrap(),
    ));
    let j: Arc<Mutex<dyn Journal>> = store.clone();
    let trust = d.join("trust");
    fs::create_dir_all(&trust).unwrap();
    fs::write(trust.join("policy.json"), fixture("policy-fixture.json")).unwrap();
    let packages = d.join("packages");
    fs::create_dir_all(&packages).unwrap();
    let p = PackageHost::open(
        &packages,
        trust.join("policy.json"),
        facts,
        wall_ms,
        Arc::clone(&j),
    )
    .unwrap();
    let h = ClaimHost::open(j, node(), 1_762_400_000_000).unwrap().0;
    (Arc::new(h.with_packages(Some(Arc::new(p)))), store)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Status, head and body of one answer.
fn ask_with(h: &Arc<ClaimHost>, request: Vec<u8>, local_uid: Option<u32>) -> (u16, String, String) {
    let h = Arc::clone(h);
    rt().block_on(async move {
        let (mut client, mut server) = tokio::io::duplex(4 * 1024 * 1024);
        let task = tokio::spawn(async move {
            match local_uid {
                Some(uid) => local::respond(&mut server, uid, &h).await,
                None => {
                    session::respond(
                        &mut server,
                        vec![4, 192, 0, 2, 7],
                        &h,
                        session::Authority::Node,
                    )
                    .await
                }
            }
        });
        client.write_all(&request).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap();
        let text = String::from_utf8(out).unwrap();
        if text.is_empty() {
            return (0, String::new(), String::new());
        }
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        (
            text[9..12].parse().unwrap(),
            head.to_owned(),
            body.to_owned(),
        )
    })
}

fn ask(h: &Arc<ClaimHost>, request: Vec<u8>) -> (u16, String, String) {
    ask_with(h, request, None)
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

fn detail(body: &str) -> String {
    let v = json(body);
    v["detail_code"]
        .as_str()
        .or_else(|| v["code"].as_str())
        .unwrap()
        .to_owned()
}

/// The claim's restricted session token, then the administrator's unrestricted login token.
fn tokens(h: &Arc<ClaimHost>) -> (String, String) {
    let body = format!(r#"{{"admin":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /local/v1/node/claim HTTP/1.1\r\nidempotency-key: ik_0123456789ABCDEFGHJKMNPQRS\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, _, b) = ask_with(h, req.into_bytes(), Some(0));
    assert_eq!(status, 201, "{b}");
    let restricted = json(&b)["session"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let body = format!(r#"{{"mechanism":"local","username":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, _, b) = ask(h, req.into_bytes());
    assert_eq!(status, 201, "{b}");
    (
        restricted,
        json(&b)["access_token"].as_str().unwrap().to_owned(),
    )
}

fn request(method: &str, target: &str, token: Option<&str>, extra: &str, body: &[u8]) -> Vec<u8> {
    let auth = token.map_or_else(String::new, |t| format!("authorization: Bearer {t}\r\n"));
    let mut r = format!(
        "{method} {target} HTTP/1.1\r\nhost: node\r\n{auth}{extra}content-length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

/// `GET /v1/system/trust` with `token`.
fn trust_get(h: &Arc<ClaimHost>, token: Option<&str>) -> (u16, String, String) {
    use nv_stx_mgmt_api::trust::TRUST_PATH;
    ask(h, request("GET", TRUST_PATH, token, "", b""))
}

/// The key ID [`admissible_policy_json`] gives the fixture publisher key.
const TRUST_VIEW_KEY_ID: &str = "trust-view-publisher-1";

/// An admissible (pre-release) policy at `generation` whose publisher key is also its root. The shipped fixture is
/// `policy_invalid` (policies.expect.json): its pre-release policy lists the reserved `fixture-` key ID, which only a
/// fixture-class policy may (SEAM-19 INV-DEP-52, F83), and a fixture-class policy is not admissible on a card build.
/// The same public key under a non-reserved key ID is an admissible pre-release policy in every build.
fn admissible_policy_json(generation: u64) -> Vec<u8> {
    let mut v =
        json(&String::from_utf8(fixture("policy-pre-release-with-fixture-key.json")).unwrap());
    v["publishers"][0]["keys"][0]["key_id"] = serde_json::json!(TRUST_VIEW_KEY_ID);
    v["roots"] = v["publishers"][0]["keys"].clone();
    v["generation"] = serde_json::json!(generation);
    serde_json::to_vec(&v).unwrap()
}

/// A claim host whose packages store verifies under `operator` (`d/trust/policy.json`), falling back to the
/// built-in anchors at `d/builtin.json` only while `operator` does not exist; returns the host, the operator path and
/// the built-in path.
fn trust_host(d: &Path) -> (Arc<ClaimHost>, PathBuf, PathBuf) {
    trust_host_with(d, BUDGETS, crate::mgmt::idempotency::Retention::unwired())
}

/// [`trust_host`] over a journal with `budgets`, its packages store on `retention`'s clock.
fn trust_host_with(
    d: &Path,
    budgets: Budgets,
    retention: crate::mgmt::idempotency::Retention,
) -> (Arc<ClaimHost>, PathBuf, PathBuf) {
    let store = Arc::new(Mutex::new(
        Store::open_settled_with(&d.join("journal"), *node().as_bytes(), budgets).unwrap(),
    ));
    let j: Arc<Mutex<dyn Journal>> = store;
    fs::create_dir_all(d.join("trust")).unwrap();
    let packages = d.join("packages");
    fs::create_dir_all(&packages).unwrap();
    let (operator, builtin) = (d.join("trust/policy.json"), d.join("builtin.json"));
    let p = PackageHost::open(
        &packages,
        operator.clone(),
        card_facts(),
        NOW_MS,
        Arc::clone(&j),
    )
    .unwrap()
    .with_builtin_trust(builtin.clone())
    .with_retention(retention);
    let h = ClaimHost::open(j, node(), 1_762_400_000_000).unwrap().0;
    (
        Arc::new(h.with_packages(Some(Arc::new(p)))),
        operator,
        builtin,
    )
}

/// `GET /v1/system/trust` (S1.6 S6-R20). DENY: no session is 401 `AUZ_TOKEN_INVALID`; the claim's restricted session
/// is 403 `AUZ_DENIED` with no policy in the body. ALLOW: node.admin gets the operator policy the verifier runs under
/// (`source` operator, the generation as revision and ETag, the root and publisher keys as key_id/alg/fingerprint),
/// and the body holds the public key in neither hex nor base64.
#[test]
fn the_trust_view_needs_node_admin_and_shows_the_verifier_policy() {
    let d = tmp("trust-view");
    let (h, operator, _) = trust_host(&d.0);
    fs::write(&operator, admissible_policy_json(7)).unwrap();
    let (restricted, admin) = tokens(&h);
    // DENY: no session
    let (status, _, body) = trust_get(&h, None);
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    // DENY: the restricted claim session
    let (status, head, body) = trust_get(&h, Some(&restricted));
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "{body}"
    );
    assert!(
        !body.contains("fixture-publisher") && !head.contains("etag"),
        "{head}{body}"
    );
    // ALLOW: node.admin
    let (status, head, body) = trust_get(&h, Some(&admin));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"7\"\r\n"), "{head}");
    let view: nv_stx_mgmt_api::trust::TrustView = serde_json::from_str(&body).unwrap();
    let v = json(&body);
    assert_eq!(
        (
            &v["source"],
            &v["revision"],
            &v["generation"],
            &v["policy_class"]
        ),
        (
            &serde_json::json!("operator"),
            &serde_json::json!("7"),
            &serde_json::json!("7"),
            &serde_json::json!("pre-release")
        )
    );
    assert!(view.unavailable_reason.is_none());
    let fp = "b648ad0180bc93b04c3479fc2731d327d3b75750a009ca7a7ab7e73dc67fe5d5";
    let key = serde_json::json!({"key_id": TRUST_VIEW_KEY_ID, "alg": "ed25519", "fingerprint": fp});
    assert_eq!(v["roots"], serde_json::json!([key.clone()]));
    assert_eq!(v["publishers"][0]["keys"], serde_json::json!([key]));
    assert_eq!(
        v["publishers"][0]["allowed_kinds"],
        serde_json::json!(["core"])
    );
    assert_eq!(
        v["publishers"][0]["allowed_classes"],
        serde_json::json!(["core"])
    );
    assert_eq!(v["freshness"]["sequence"], serde_json::json!(1));
    assert_eq!(v["freshness_max_age_s"], serde_json::json!(86400));
    trust_members_exact(&v, &["unavailable_reason", "latest_record_seq"]);
    // the view is the verifier's own policy: the same load_trust over the same paths
    let policy = load_trust(&operator, None).unwrap();
    assert_eq!(view.generation, Some(policy.generation.to_string()));
    // public key bytes are never in the body, in hex or base64
    let pk = &policy.roots[0].public_key;
    assert!(!pk.is_empty());
    let pk_hex: String = pk.iter().map(|b| format!("{b:02x}")).collect();
    for leak in [pk_hex.as_str(), "ktjfDqKdrNf8e3x7es5/t08fLpE", "public_key"] {
        assert!(!body.contains(leak), "{leak}: {body}");
    }
}

/// The served trust view `v` has exactly `nv_stx_mgmt_api::trust::MEMBERS` less `absent` (optional members not
/// set), and every root, publisher, publisher key, builder, builder key and the freshness exactly its parts' members.
fn trust_members_exact(v: &serde_json::Value, absent: &[&str]) {
    use nv_stx_mgmt_api::trust::{
        BUILDER_MEMBERS, FRESHNESS_MEMBERS, KEY_MEMBERS, MEMBERS, OPTIONAL_MEMBERS,
        PUBLISHER_MEMBERS,
    };
    let sets = |o: &serde_json::Value, members: &[&str]| {
        let mut got: Vec<String> = o
            .as_object()
            .unwrap_or_else(|| panic!("not an object: {o}"))
            .keys()
            .cloned()
            .collect();
        got.sort_unstable();
        let mut want: Vec<String> = members.iter().map(|m| (*m).to_owned()).collect();
        want.sort_unstable();
        assert_eq!(got, want, "exactly the members: {o}");
    };
    assert!(absent.iter().all(|a| OPTIONAL_MEMBERS.contains(a)));
    let top: Vec<&str> = MEMBERS
        .into_iter()
        .filter(|m| !absent.contains(m))
        .collect();
    sets(v, &top);
    let keys = |list: &serde_json::Value| {
        for k in list.as_array().unwrap() {
            sets(k, &KEY_MEMBERS);
        }
    };
    keys(&v["roots"]);
    for p in v["publishers"].as_array().unwrap() {
        sets(p, &PUBLISHER_MEMBERS);
        keys(&p["keys"]);
    }
    for b in v["builders"].as_array().unwrap() {
        sets(b, &BUILDER_MEMBERS);
        keys(&b["keys"]);
    }
    if !v["freshness"].is_null() {
        sets(&v["freshness"], &FRESHNESS_MEMBERS);
    }
}

/// `GET /v1/system/trust` fails closed exactly as `load_trust` does (S1.6 S6-R20). ALLOW: with no operator file the
/// built-in anchors are the source. DENY (no policy shown): an unparseable operator file is `source` none with
/// `unavailable_reason` no_admissible_policy and no ETag, never the built-in anchors; with neither file, the same.
#[test]
fn the_trust_view_fails_closed_without_an_admissible_policy() {
    let d = tmp("trust-none");
    let (h, operator, builtin) = trust_host(&d.0);
    let (_, admin) = tokens(&h);
    let none = |head: &str, body: &str| {
        let v = json(body);
        assert_eq!(v["source"], serde_json::json!("none"), "{body}");
        assert_eq!(
            v["unavailable_reason"],
            serde_json::json!("no_admissible_policy")
        );
        for f in [
            "revision",
            "generation",
            "policy_class",
            "freshness",
            "freshness_max_age_s",
        ] {
            assert!(v[f].is_null(), "{f}: {body}");
        }
        assert_eq!(v["roots"], serde_json::json!([]));
        assert!(!head.contains("etag"), "{head}");
        trust_members_exact(&v, &["latest_record_seq"]);
    };
    // neither file
    let (status, head, body) = trust_get(&h, Some(&admin));
    assert_eq!(status, 200, "{body}");
    none(&head, &body);
    // ALLOW: no operator file, the built-in anchors
    fs::write(&builtin, admissible_policy_json(3)).unwrap();
    let (status, head, body) = trust_get(&h, Some(&admin));
    assert_eq!(
        (status, &json(&body)["source"]),
        (200, &serde_json::json!("builtin"))
    );
    assert!(head.contains("etag: \"3\"\r\n"), "{head}");
    // DENY: an unparseable operator file is no policy, never the built-in anchors
    fs::write(&operator, b"{not json").unwrap();
    assert!(load_trust(&operator, Some(&builtin)).is_none());
    let (status, head, body) = trust_get(&h, Some(&admin));
    assert_eq!(status, 200, "{body}");
    none(&head, &body);
}

/// `PUT /v1/system/trust` with `token`, `if_match` and `key` (`None`: the header is absent) and `body`.
fn trust_put(
    h: &Arc<ClaimHost>,
    token: Option<&str>,
    if_match: Option<&str>,
    key: Option<&str>,
    body: &[u8],
) -> (u16, String, String) {
    use nv_stx_mgmt_api::trust::TRUST_PATH;
    let mut extra = String::new();
    if let Some(k) = key {
        extra.push_str(&format!("idempotency-key: {k}\r\n"));
    }
    if let Some(m) = if_match {
        extra.push_str(&format!("if-match: {m}\r\n"));
    }
    ask(h, request("PUT", TRUST_PATH, token, &extra, body))
}

/// S6i C5. DENY: with an empty journal and neither the operator file nor the built-in anchors there is no current
/// policy, so the PUT is 412 `ERR_REVISION_CONFLICT` whose params name `reason` `no_current_policy` and `recovery`
/// `nv-stxctl trust reprovision`, and nothing is journalled. PRESERVE: a stale If-Match under a current policy is
/// still a plain 412 without those params.
#[test]
fn the_trust_put_without_a_policy_names_the_reason_and_the_recovery() {
    let d = tmp("trust-put-none");
    let (h, operator, _) = trust_host(&d.0);
    let (_, admin) = tokens(&h);
    let before = journal_frames(&h).len();
    let (status, _, body) = trust_put(
        &h,
        Some(&admin),
        Some("\"1\""),
        Some(TRUST_KEY),
        &admissible_policy_json(2),
    );
    assert_eq!(status, 412, "{body}");
    let v = json(&body);
    assert_eq!(
        (&v["params"]["reason"], &v["params"]["recovery"]),
        (
            &serde_json::json!("no_current_policy"),
            &serde_json::json!("nv-stxctl trust reprovision")
        ),
        "{body}"
    );
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    // PRESERVE: an operator policy at gen 3 is current; a stale If-Match is 412 without the no-policy params
    fs::write(&operator, admissible_policy_json(3)).unwrap();
    let (status, _, body) = trust_put(
        &h,
        Some(&admin),
        Some("\"1\""),
        Some("trust-put-key-0000000002"),
        &admissible_policy_json(4),
    );
    assert_eq!(status, 412, "{body}");
    assert!(json(&body)["params"]["reason"].is_null(), "{body}");
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
}

/// Every frame of `h`'s host journal.
fn journal_frames(h: &Arc<ClaimHost>) -> Vec<nv_stx_journal::frame::Frame> {
    h.packages
        .as_ref()
        .unwrap()
        .journal
        .lock()
        .unwrap()
        .frames()
        .to_vec()
}

/// The generation in force: `GET /v1/system/trust` (body and ETag) and the verifier's own `effective_trust()` agree
/// on it, and it comes from the journal.
fn trust_in_force(h: &Arc<ClaimHost>, admin: &str) -> u64 {
    let (status, head, body) = trust_get(h, Some(admin));
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!(v["source"], serde_json::json!("journal"), "{body}");
    let g: u64 = v["generation"].as_str().unwrap().parse().unwrap();
    assert!(head.contains(&format!("etag: \"{g}\"\r\n")), "{head}");
    let (source, policy) = h.packages.as_ref().unwrap().effective_trust();
    assert_eq!(
        (source, policy.map(|p| p.generation)),
        (TrustSource::Journal, Some(g))
    );
    g
}

const TRUST_KEY: &str = "trust-put-key-0000000001";

/// SEAM-20 INV-ERR-13, kind `request` on `PUT /v1/system/trust` (type A; SEAM-20 owner ruling, 8 November 2026). DENY:
/// a batch whose append reports `Io` after it landed is no 200: the 5xx `ERR_OUTCOME_UNKNOWN` passes `Problem::check`
/// and reconciles by its own `request_id` (kind `request`). ALLOW: after reopening the journal, the `0x8011` batch is
/// durable and its audit record holds that same request ID, 16 bytes.
#[test]
fn ct_err_13_an_unknown_trust_put_reconciles_by_its_request_id() {
    let d = tmp("trust-put-unknown");
    let lj = Arc::new(Mutex::new(crate::mgmt::local::tests::LandThenFail::new(
        Store::open_settled_with(&d.0.join("journal"), *node().as_bytes(), BUDGETS).unwrap(),
    )));
    let j: Arc<Mutex<dyn Journal>> = lj.clone();
    fs::create_dir_all(d.0.join("trust")).unwrap();
    let packages = d.0.join("packages");
    fs::create_dir_all(&packages).unwrap();
    let operator = d.0.join("trust/policy.json");
    fs::write(&operator, admissible_policy_json(3)).unwrap();
    let p = PackageHost::open(&packages, operator, card_facts(), NOW_MS, Arc::clone(&j)).unwrap();
    let h = Arc::new(
        ClaimHost::open(j, node(), 1_762_400_000_000)
            .unwrap()
            .0
            .with_packages(Some(Arc::new(p))),
    );
    let (_, admin) = tokens(&h);
    lj.lock().unwrap().land_then_fail = true;
    let (status, _, body) = trust_put(
        &h,
        Some(&admin),
        Some("\"3\""),
        Some(TRUST_KEY),
        &admissible_policy_json(4),
    );
    let problem: nv_stx_errors::map::problem::Problem = serde_json::from_str(&body).unwrap();
    assert_eq!(problem.check(), Ok(()), "{body}");
    assert!((500..=599).contains(&status), "{status}: {body}");
    let v = json(&body);
    assert_eq!(v["detail_code"], "ERR_OUTCOME_UNKNOWN", "{body}");
    assert_eq!(v["effect"], "unknown", "{body}");
    assert_eq!(v["reconcile"]["kind"], "request", "{body}");
    assert_eq!(v["reconcile"]["id"], v["request_id"], "{body}");
    let rq = nv_stx_types::id::RequestId::parse_text(&problem.request_id).unwrap();
    drop((h, lj));

    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    let s = Store::open_settled_with(&d.0.join("journal"), *node().as_bytes(), BUDGETS).unwrap();
    let (mut batch, mut found) = (Vec::new(), Vec::new());
    for f in Journal::frames(&s) {
        if f.flags & FLAG_BATCH_START != 0 {
            batch.clear();
        }
        batch.push(f.clone());
        if f.flags & FLAG_BATCH_END != 0
            && batch
                .iter()
                .any(|f| f.record_type == crate::mgmt::trust_record::RECORD_TYPE)
        {
            for a in batch
                .iter()
                .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            {
                let ev = nv_stx_telemetry::audit::decode(&a.payload).unwrap();
                found.push(ev.event().request_id.clone());
            }
        }
    }
    assert_eq!(
        found,
        vec![rq.as_bytes().to_vec()],
        "one landed trust batch, its audit record holding the request ID"
    );
}

/// `POST /local/v1/trust/reprovision` on `agent.admin.local` (S1.6 S6-R27), over these trust helpers.
mod reprovision;

/// F3 of #2150: the trust PUT's freshness only from a trust-root-signed timestamp, over these trust helpers.
mod trust_timestamp;

/// WP-D1-02 E1: console HTTP ops served by the upload routes as the console delegate, over these upload helpers.
mod channel;

/// WP-D1-03 T6a: the core-upgrade plan, start and view, on agent.mgmt and over the console channel.
mod upgrades;

/// WP-D0-07 S1.7 PR-2: `POST /v1/system/plugin-installations` against a fake helper.
mod installs;

/// WP-D1-18 slice 2: the recovery evidence's providers section over this store's installation records.
mod recovery_evidence;

/// S1.6 S6-R24 DENY, from a journalled gen 5 admissible policy: no session 401; the restricted claim session 403
/// `AUZ_DENIED` (with the right If-Match); no Idempotency-Key; no If-Match 428; a stale `If-Match: "4"` 412; a body at
/// gen 5 (equal) and gen 4 `DEP_ROLLBACK_REFUSED`; a fixture-class policy (inadmissible in a default build), a class
/// change and unparseable JSON refused. After each: the journal is unchanged, GET shows gen 5 and the verifier's
/// `effective_trust()` is gen 5.
#[test]
fn the_trust_put_refusals_journal_nothing_and_keep_the_old_policy() {
    let d = tmp("trust-put-deny");
    let (h, _, _) = trust_host_seeded(&d.0, &[trust_record_at(5)]);
    let (restricted, admin) = tokens(&h);
    assert_eq!(trust_in_force(&h, &admin), 5);
    let before = journal_frames(&h).len();
    let gen6 = admissible_policy_json(6);
    let unchanged = |what: &str| {
        assert_eq!(journal_frames(&h).len(), before, "{what}: journalled");
        assert_eq!(trust_in_force(&h, &admin), 5, "{what}: not gen 5");
    };
    let refused = |r: (u16, String, String)| (r.0, detail(&r.2));
    // DENY: no session
    let r = trust_put(&h, None, Some("\"5\""), Some(TRUST_KEY), &gen6);
    assert_eq!(refused(r), (401, "AUZ_TOKEN_INVALID".to_owned()));
    unchanged("no session");
    // DENY: the restricted claim session, with the right If-Match
    let r = trust_put(&h, Some(&restricted), Some("\"5\""), Some(TRUST_KEY), &gen6);
    assert_eq!(refused(r), (403, "AUZ_DENIED".to_owned()));
    unchanged("restricted");
    // DENY: no Idempotency-Key
    let r = trust_put(&h, Some(&admin), Some("\"5\""), None, &gen6);
    assert_eq!(refused(r).1, "ERR_IDEMPOTENCY_KEY_REQUIRED");
    unchanged("no key");
    // DENY: no If-Match
    let r = trust_put(&h, Some(&admin), None, Some(TRUST_KEY), &gen6);
    assert_eq!(refused(r), (428, "ERR_PRECONDITION_REQUIRED".to_owned()));
    unchanged("no If-Match");
    // DENY: a stale If-Match
    let r = trust_put(&h, Some(&admin), Some("\"4\""), Some(TRUST_KEY), &gen6);
    assert_eq!(refused(r), (412, "ERR_REVISION_CONFLICT".to_owned()));
    unchanged("stale If-Match");
    // DENY: rollback, an equal and a lower generation
    for (i, g) in [5u64, 4].into_iter().enumerate() {
        let key = format!("trust-put-rollback-{i:06}");
        let r = trust_put(
            &h,
            Some(&admin),
            Some("\"5\""),
            Some(&key),
            &admissible_policy_json(g),
        );
        assert_eq!(refused(r).1, "DEP_ROLLBACK_REFUSED", "gen {g}");
        unchanged("rollback");
    }
    // DENY: a fixture-class policy (inadmissible in a default build; a class change in any build)
    let mut fx = json(&String::from_utf8(fixture("policy-fixture.json")).unwrap());
    fx["generation"] = serde_json::json!(6);
    let fx = serde_json::to_vec(&fx).unwrap();
    let parsed = TrustPolicy::from_json(&fx).unwrap();
    assert_eq!(parsed.policy_class, nv_stx_package::PolicyClass::Fixture);
    #[cfg(not(feature = "bed-probe-root"))]
    assert!(!admissible_policy(&parsed));
    let r = trust_put(
        &h,
        Some(&admin),
        Some("\"5\""),
        Some("trust-put-fixture-0001"),
        &fx,
    );
    let (status, code) = refused(r);
    assert!((400..500).contains(&status), "{status}");
    assert_eq!(code, "MGT_FIELD_INVALID");
    unchanged("fixture class");
    // DENY: a class change (pre-release to production), an otherwise admissible policy
    let mut prod = json(&String::from_utf8(gen6.clone()).unwrap());
    prod["policy_class"] = serde_json::json!("production");
    let prod = serde_json::to_vec(&prod).unwrap();
    let parsed = TrustPolicy::from_json(&prod).unwrap();
    assert_eq!(parsed.policy_class, nv_stx_package::PolicyClass::Production);
    assert!(admissible_policy(&parsed));
    let r = trust_put(
        &h,
        Some(&admin),
        Some("\"5\""),
        Some("trust-put-class-00001"),
        &prod,
    );
    assert_eq!(refused(r).1, "MGT_FIELD_INVALID");
    unchanged("class change");
    // DENY: unparseable JSON
    let r = trust_put(
        &h,
        Some(&admin),
        Some("\"5\""),
        Some("trust-put-junk-000001"),
        b"{not json",
    );
    assert_eq!(refused(r).1, "MGT_FIELD_INVALID");
    unchanged("unparseable");
}

/// S1.6 S6-R24/R25 ALLOW: node.admin with `If-Match: "5"` and a gen 6 body gets 200 with ETag "6"; the journal gained
/// exactly one `0x8011` record and one `mgt.trust.updated` audit record, in ONE batch; GET and the verifier then use
/// gen 6. The same key and body replay with `Idempotent-Replayed`; the same key with another body is
/// `ERR_IDEMPOTENCY_KEY_REUSED` (DENY, nothing journalled); the old If-Match is now stale. After a restart over the same
/// state, gen 6 is still in force.
#[test]
fn the_trust_put_journals_one_batch_and_takes_effect() {
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    let d = tmp("trust-put-allow");
    let (h, _, _) = trust_host_seeded(&d.0, &[trust_record_at(5)]);
    let (_, admin) = tokens(&h);
    let before = journal_frames(&h).len();
    let gen6 = admissible_policy_json(6);
    let (status, head, body) = trust_put(&h, Some(&admin), Some("\"5\""), Some(TRUST_KEY), &gen6);
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"6\"\r\n"), "{head}");
    assert!(!head.contains("idempotent-replayed"), "{head}");
    let v = json(&body);
    assert_eq!(
        (&v["source"], &v["generation"]),
        (&serde_json::json!("journal"), &serde_json::json!("6"))
    );
    // exactly one batch: the 0x8011 record, the answer's 0x0042 idempotency record, then the audit record
    let frames = journal_frames(&h);
    let new = &frames[before..];
    assert_eq!(new.len(), 3);
    assert_eq!(
        (new[0].record_type, new[1].record_type, new[2].record_type),
        (
            crate::mgmt::trust_record::RECORD_TYPE,
            nv_stx_mgmt_api::idempotency::RECORD_TYPE,
            crate::journal::store::AUDIT_RECORD
        )
    );
    assert!(new[0].flags & FLAG_BATCH_START != 0 && new[0].flags & FLAG_BATCH_END == 0);
    assert!(new[1].flags & (FLAG_BATCH_START | FLAG_BATCH_END) == 0);
    assert!(new[2].flags & FLAG_BATCH_START == 0 && new[2].flags & FLAG_BATCH_END != 0);
    let (json6, _) =
        crate::mgmt::trust_record::decode_trust_record(&new[0].payload, new[0].payload_version)
            .unwrap();
    assert_eq!(json6, gen6, "the exact bytes the PUT sent");
    let ev = nv_stx_telemetry::audit::decode(&new[2].payload).unwrap();
    // the 0x0042 record holds the answer and names this batch's audit event
    let rec = nv_stx_mgmt_api::idempotency::decode_idempotency_record(
        &new[1].payload,
        new[1].payload_version,
    )
    .unwrap();
    assert_eq!(
        (rec.key.as_str(), rec.operation.as_str(), rec.http_status),
        (TRUST_KEY, super::TRUST_UPDATE_OPERATION, 200)
    );
    assert_eq!(rec.etag.as_deref(), Some("\"6\""));
    assert_eq!(
        rec.body,
        nv_stx_mgmt_api::idempotency::ReplayBody::Inline(body.clone().into_bytes())
    );
    assert_eq!(
        rec.audit_ref.as_bytes().as_slice(),
        ev.event().event_id.as_slice()
    );
    assert!(!rec.time_qualified, "the agent's clock is unqualified");
    let ev = ev.event();
    assert_eq!(
        ev.kind_code,
        nv_stx_telemetry::audit::kinds::MGT_TRUST_UPDATED
    );
    match ev.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(nv_stx_telemetry::audit::proto::audit_details::Details::MgtTrustUpdated(m)) => {
            assert_eq!((m.from_generation, m.to_generation), (5, 6));
            assert_eq!(
                m.policy_sha256,
                nv_stx_package::digest::hex(&nv_stx_package::sha256(&gen6))
            );
            assert_eq!(m.policy_class, "pre-release");
        }
        other => panic!("details {other:?}"),
    }
    // GET and the verifier use gen 6
    assert_eq!(trust_in_force(&h, &admin), 6);
    // the same key and body replay the first answer, journalling nothing
    let (status, head2, body2) = trust_put(&h, Some(&admin), Some("\"5\""), Some(TRUST_KEY), &gen6);
    assert_eq!(status, 200, "{body2}");
    assert!(
        head2.contains("idempotent-replayed: true\r\n") && head2.contains("etag: \"6\"\r\n"),
        "{head2}"
    );
    assert_eq!(body2, body);
    assert_eq!(journal_frames(&h).len(), frames.len());
    // DENY: the same key with another body
    let (status, _, b) = trust_put(
        &h,
        Some(&admin),
        Some("\"6\""),
        Some(TRUST_KEY),
        &admissible_policy_json(7),
    );
    assert_eq!(detail(&b), "ERR_IDEMPOTENCY_KEY_REUSED", "{status}");
    assert_eq!(journal_frames(&h).len(), frames.len());
    // DENY: the old revision is stale now
    let (status, _, b) = trust_put(
        &h,
        Some(&admin),
        Some("\"5\""),
        Some("trust-put-key-0000000002"),
        &admissible_policy_json(7),
    );
    assert_eq!(
        (status, detail(&b)),
        (412, "ERR_REVISION_CONFLICT".to_owned())
    );
    assert_eq!(journal_frames(&h).len(), frames.len());
    assert_eq!(trust_in_force(&h, &admin), 6);
    // a restart over the same state: gen 6 from the journal
    drop(h);
    let (h, _, _) = trust_host(&d.0);
    let (source, policy) = h.packages.as_ref().unwrap().effective_trust();
    assert_eq!(
        (source, policy.map(|p| p.generation)),
        (TrustSource::Journal, Some(6))
    );
}

/// The `0x0042` idempotency records among `frames`, decoded.
fn idempotency_records(
    frames: &[nv_stx_journal::frame::Frame],
) -> Vec<nv_stx_mgmt_api::idempotency::IdempotencyRecord> {
    use nv_stx_mgmt_api::idempotency::{RECORD_TYPE, decode_idempotency_record};
    frames
        .iter()
        .filter(|f| f.record_type == RECORD_TYPE)
        .map(|f| decode_idempotency_record(&f.payload, f.payload_version).unwrap())
        .collect()
}

/// SEAM-17 INV-MGT-07/-10 (CT-MGT-10), the trust PUT across a restart. DENY: a host rebuilt from the same journal
/// directory answers the same key and body with the stored 200 (`Idempotent-Replayed`, ETag `"6"`), never a 412
/// against the generation it now holds, and journals nothing; the same key with another body is 409
/// `ERR_IDEMPOTENCY_KEY_REUSED` and applies nothing. ALLOW: a new key applies once, and the journal holds exactly one
/// change batch (`0x8011`, `0x0042`, audit) per applied key.
#[test]
fn ct_mgt_10_trust_put_replays_its_stored_answer_after_a_restart() {
    use crate::mgmt::trust_record::RECORD_TYPE as TRUST_RECORD;
    let d = tmp("trust-put-restart");
    let (h, _, _) = trust_host_seeded(&d.0, &[trust_record_at(5)]);
    let (_, admin) = tokens(&h);
    let gen6 = admissible_policy_json(6);
    let (status, _, first) = trust_put(&h, Some(&admin), Some("\"5\""), Some(TRUST_KEY), &gen6);
    assert_eq!(status, 200, "{first}");
    drop(h);

    // the restart: the replay state comes back from the journal alone
    let (h, _, _) = trust_host(&d.0);
    let admin = login(&h);
    let after_restart = journal_frames(&h).len();
    let (status, head, body) = trust_put(&h, Some(&admin), Some("\"5\""), Some(TRUST_KEY), &gen6);
    assert_eq!(status, 200, "{body}");
    assert!(
        head.contains("idempotent-replayed: true\r\n") && head.contains("etag: \"6\"\r\n"),
        "{head}"
    );
    assert_eq!(body, first, "the stored answer, byte for byte");
    assert_eq!(
        journal_frames(&h).len(),
        after_restart,
        "a replay journals nothing"
    );
    // DENY: the same key with another body (and the current If-Match) is a conflict and runs nothing
    let (status, _, b) = trust_put(
        &h,
        Some(&admin),
        Some("\"6\""),
        Some(TRUST_KEY),
        &admissible_policy_json(7),
    );
    assert_eq!(
        (status, detail(&b)),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned())
    );
    assert_eq!(journal_frames(&h).len(), after_restart);
    assert_eq!(trust_in_force(&h, &admin), 6);

    // ALLOW: a new key applies once; its retry replays
    let key7 = "trust-put-key-0000000007";
    let gen7 = admissible_policy_json(7);
    let (status, head, body7) = trust_put(&h, Some(&admin), Some("\"6\""), Some(key7), &gen7);
    assert_eq!(status, 200, "{body7}");
    assert!(!head.contains("idempotent-replayed"), "{head}");
    let (status, head, again) = trust_put(&h, Some(&admin), Some("\"6\""), Some(key7), &gen7);
    assert_eq!((status, again), (200, body7));
    assert!(head.contains("idempotent-replayed: true\r\n"), "{head}");
    assert_eq!(trust_in_force(&h, &admin), 7);
    // one change batch per applied key: the seed (no key), gen 6 under TRUST_KEY, gen 7 under key7
    let frames = journal_frames(&h);
    let trust: Vec<usize> = frames
        .iter()
        .enumerate()
        .filter(|(_, f)| f.record_type == TRUST_RECORD)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(trust.len(), 3, "gen 5 seeded, 6 and 7 applied once each");
    for &i in &trust[1..] {
        assert_eq!(
            frames[i + 1].record_type,
            nv_stx_mgmt_api::idempotency::RECORD_TYPE,
            "each change carries its idempotency record in its own batch"
        );
    }
    let keys: Vec<String> = idempotency_records(&frames)
        .into_iter()
        .map(|r| r.key)
        .collect();
    assert_eq!(keys, [TRUST_KEY.to_owned(), key7.to_owned()]);
}

/// SEAM-20 INV-ERR-24 (CT-MGT-10): the record is keyed by actor and key. DENY: another principal retrying with the
/// first principal's key and body is a fresh request, so it never receives the first principal's stored 200: after a
/// restart its stale If-Match is a plain 412 and nothing is journalled. ALLOW: the same key under that principal with
/// the current If-Match applies, as its own record.
#[test]
fn ct_mgt_10_another_principal_never_gets_the_first_principals_answer() {
    let d = tmp("trust-put-actor");
    let (h, _, _) = trust_host_seeded(&d.0, &[trust_record_at(5)]);
    let (_, admin) = tokens(&h);
    let gen6 = admissible_policy_json(6);
    let (status, _, b) = trust_put(&h, Some(&admin), Some("\"5\""), Some(TRUST_KEY), &gen6);
    assert_eq!(status, 200, "{b}");
    drop(h);
    let (h, _, _) = trust_host(&d.0);
    let p = h.packages.as_ref().unwrap();
    let before = journal_frames(&h).len();
    let other = PrincipalId::from_bytes([0x5b; 16]).unwrap();
    let rq = nv_stx_types::id::RequestId::from_bytes([0x42; 16]).unwrap();
    match p.update_trust(other, TRUST_KEY, "\"5\"", &[], &gen6, &rq) {
        Answer::Refused(r) => {
            assert!(
                r == Refusal::problem(err::ERR_REVISION_CONFLICT),
                "a fresh 412"
            );
        }
        Answer::Replayed(..) | Answer::ReplayedTagged(..) => {
            panic!("another principal got the first principal's stored answer")
        }
        _ => panic!("another principal's stale If-Match was applied"),
    }
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    // ALLOW: its own request under the same key applies
    let gen7 = admissible_policy_json(7);
    match p.update_trust(other, TRUST_KEY, "\"6\"", &[], &gen7, &rq) {
        Answer::Tagged(200, _, tag) => assert_eq!(tag, "\"7\""),
        _ => panic!("the other principal's own request was not applied"),
    }
    let recs = idempotency_records(&journal_frames(&h));
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].key, recs[1].key);
    assert_ne!(recs[0].actor, recs[1].actor, "one record per actor");
    assert_eq!(recs[1].actor, other);
}

/// SEAM-19 §3.20 (CT-MGT-10): the `0x0042` records are on disk. `recover::scan` over the journal's `log-*.nvj` files,
/// read independently of the store, returns the same idempotency records the host answered from.
#[test]
fn ct_mgt_10_the_idempotency_records_read_back_from_the_journal_files() {
    let d = tmp("trust-put-scan");
    let (h, _, _) = trust_host_seeded(&d.0, &[trust_record_at(5)]);
    let (_, admin) = tokens(&h);
    for (g, key) in [(6, TRUST_KEY), (7, "trust-put-key-0000000007")] {
        let (status, _, b) = trust_put(
            &h,
            Some(&admin),
            Some(&format!("\"{}\"", g - 1)),
            Some(key),
            &admissible_policy_json(g),
        );
        assert_eq!(status, 200, "{b}");
    }
    let in_memory = idempotency_records(&journal_frames(&h));
    drop(h);
    let dir = d.0.join("journal");
    let mut logs: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with("log-") && n.ends_with(".nvj")
        })
        .collect();
    logs.sort();
    assert!(!logs.is_empty(), "no log segment in {}", dir.display());
    let bytes: Vec<Vec<u8>> = logs.iter().map(|p| fs::read(p).unwrap()).collect();
    let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let scan = nv_stx_journal::recover::scan(&refs);
    assert!(scan.truncate.is_none(), "a clean tail");
    let on_disk = idempotency_records(&scan.frames);
    assert_eq!(on_disk.len(), 2);
    assert_eq!(on_disk, in_memory);
    assert_eq!(on_disk[0].key, TRUST_KEY);
    assert_eq!(on_disk[1].etag.as_deref(), Some("\"7\""));
}

// ---- Retention on the boot clock (XO ruling, 10 November 2026, under SEAM-20 §3.16) ----

const BOOT_A: [u8; 16] = [0xA1; 16];
const BOOT_B: [u8; 16] = [0xB2; 16];
const HOUR_NS: u64 = 3_600_000_000_000;

/// The principal the direct `update_trust` calls act as (the route's authorization is not under test here).
fn trust_actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5b; 16]).unwrap()
}

/// The clock of this test node on `boot`.
fn retention_on(
    boot: &Arc<crate::mgmt::idempotency::FakeBoot>,
) -> crate::mgmt::idempotency::Retention {
    crate::mgmt::idempotency::Retention::new(boot.clone(), *node().as_bytes())
}

/// `update_trust` under `key` with If-Match `"<if_match>"` and the admissible policy at `generation`.
fn put_trust(p: &PackageHost, key: &str, if_match: u64, generation: u64) -> Answer {
    let rq = nv_stx_types::id::RequestId::from_bytes([0x42; 16]).unwrap();
    p.update_trust(
        trust_actor(),
        key,
        &format!("\"{if_match}\""),
        &[],
        &admissible_policy_json(generation),
        &rq,
    )
}

fn applied(a: Answer, generation: u64, what: &str) {
    match a {
        Answer::Tagged(200, _, tag) => assert_eq!(tag, format!("\"{generation}\""), "{what}"),
        Answer::Refused(r) => panic!("{what}: refused {r:?}"),
        Answer::ReplayedTagged(..) => panic!("{what}: replayed, not applied"),
        _ => panic!("{what}: not applied"),
    }
}

fn replayed(a: Answer, generation: u64, what: &str) {
    match a {
        Answer::ReplayedTagged(200, _, tag) => {
            assert_eq!(tag, format!("\"{generation}\""), "{what}")
        }
        Answer::Refused(r) => panic!("{what}: refused {r:?}"),
        _ => panic!("{what}: not the stored answer"),
    }
}

fn refused(a: Answer, code: ErrorCode, what: &str) {
    match a {
        Answer::Refused(r) => assert!(r == Refusal::problem(code), "{what}: {r:?}"),
        Answer::RefusedWith(c, _) => assert_eq!(c, code, "{what}"),
        _ => panic!("{what}: not refused"),
    }
}

/// The journal's frames as `recover::scan` reads them from the `log-*.nvj` files, independently of the store.
fn scan_journal(d: &Path) -> Vec<nv_stx_journal::frame::Frame> {
    let dir = d.join("journal");
    let mut logs: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with("log-") && n.ends_with(".nvj")
        })
        .collect();
    logs.sort();
    let bytes: Vec<Vec<u8>> = logs.iter().map(|p| fs::read(p).unwrap()).collect();
    let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let scan = nv_stx_journal::recover::scan(&refs);
    assert!(scan.truncate.is_none(), "a clean tail");
    scan.frames
}

/// `n` `0x0042` records of this node (distinct keys), stamped `boot`, in batches of 64.
fn idempotency_batches(
    n: usize,
    boot: Option<nv_stx_mgmt_api::idempotency::BootStamp>,
) -> Vec<Vec<(u16, u16, Vec<u8>)>> {
    use crate::mgmt::idempotency::{Binding, Outcome, record};
    let recs: Vec<(u16, u16, Vec<u8>)> = (0..n)
        .map(|i| {
            let key = format!("ik_seeded_{i:08}_xxxx");
            let b = Binding::new(
                *node().as_bytes(),
                trust_actor(),
                &key,
                super::TRUST_UPDATE_OPERATION,
                nv_stx_mgmt_api::trust::TRUST_PATH,
                None,
                [0; 32],
            )
            .unwrap();
            let o = Outcome {
                status: 200,
                body: b"{}",
                link: nv_stx_mgmt_api::trust::TRUST_PATH,
                etag: None,
                resource_id: None,
            };
            let audit = nv_stx_types::id::AuditEventId::from_bytes([0xA3; 16]).unwrap();
            record(&b, &o, audit, NOW_MS, boot).unwrap()
        })
        .collect();
    recs.chunks(64).map(<[_]>::to_vec).collect()
}

/// Brief test 2, same boot. ALLOW: within `R` the retry replays the stored 200. DENY of a replay: once
/// `now - boottime >= R` the record has expired, so the same retry is a fresh request and its stale If-Match is a
/// plain 412 with nothing journalled, and the same key with the current If-Match and another body is a new effect
/// (200), never a 409. The expired row stays in the journal (no delete rows; read back with `recover::scan`) and no longer counts.
#[test]
fn ct_mgt_10_trust_put_retry_after_r_is_a_fresh_request() {
    use crate::mgmt::idempotency::{FakeBoot, RETENTION_NS, live_usage};
    let d = tmp("trust-retention");
    seed_trust(&d.0, &[trust_record_at(5)], BUDGETS);
    let boot = FakeBoot::at(BOOT_A, HOUR_NS);
    let (h, _, _) = trust_host_with(&d.0, BUDGETS, retention_on(&boot));
    let p = h.packages.as_ref().unwrap();
    applied(put_trust(p, TRUST_KEY, 5, 6), 6, "the first PUT");
    boot.advance(RETENTION_NS - 1);
    replayed(put_trust(p, TRUST_KEY, 5, 6), 6, "the retry inside R");
    boot.advance(1);
    let before = journal_frames(&h).len();
    refused(
        put_trust(p, TRUST_KEY, 5, 6),
        err::ERR_REVISION_CONFLICT,
        "the retry at R is fresh: its If-Match is stale",
    );
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    applied(
        put_trust(p, TRUST_KEY, 6, 7),
        7,
        "the same key, current If-Match, another body",
    );
    // read back from the files: the expired row is still there, stamped at its outcome; the new one too
    let frames = scan_journal(&d.0);
    let recs = idempotency_records(&frames);
    assert_eq!(recs.len(), 2);
    assert!(recs.iter().all(|r| r.key == TRUST_KEY));
    assert_eq!(
        recs.iter()
            .map(|r| r.boot.map(|b| (b.boot_id, b.boottime_ns)))
            .collect::<Vec<_>>(),
        [
            Some((BOOT_A, HOUR_NS)),
            Some((BOOT_A, HOUR_NS + RETENTION_NS))
        ]
    );
    let at = retention_on(&boot).at(Some(*node().as_bytes()));
    assert_eq!(
        live_usage(&Default::default(), &frames, &at).0,
        1,
        "only the new record counts"
    );
}

/// Brief tests 1 and 3, across agent restarts. ALLOW: a host rebuilt over the same journal in the same boot inside
/// `R` replays; in a new boot it still replays while this boot's clock is under `R`, however late in the earlier boot
/// the record was written. DENY of a replay: once this boot's clock reaches `R`, the retry is fresh (a plain 412).
#[test]
fn ct_mgt_10_trust_put_replay_across_a_reboot_until_this_boot_passes_r() {
    use crate::mgmt::idempotency::{FakeBoot, RETENTION_NS};
    let d = tmp("trust-reboot");
    seed_trust(&d.0, &[trust_record_at(5)], BUDGETS);
    let late_in_a = 30 * 24 * HOUR_NS;
    let boot = FakeBoot::at(BOOT_A, late_in_a);
    {
        let (h, _, _) = trust_host_with(&d.0, BUDGETS, retention_on(&boot));
        applied(
            put_trust(h.packages.as_ref().unwrap(), TRUST_KEY, 5, 6),
            6,
            "PUT",
        );
    }
    // an agent restart in the same boot, inside R
    boot.advance(HOUR_NS);
    let (h, _, _) = trust_host_with(&d.0, BUDGETS, retention_on(&boot));
    replayed(
        put_trust(h.packages.as_ref().unwrap(), TRUST_KEY, 5, 6),
        6,
        "same boot, after a restart",
    );
    drop(h);
    // a reboot: boot B, an hour in
    boot.set(Some(BOOT_B), Some(HOUR_NS));
    let (h, _, _) = trust_host_with(&d.0, BUDGETS, retention_on(&boot));
    let p = h.packages.as_ref().unwrap();
    replayed(put_trust(p, TRUST_KEY, 5, 6), 6, "boot B, under R");
    boot.set(Some(BOOT_B), Some(RETENTION_NS - 1));
    replayed(put_trust(p, TRUST_KEY, 5, 6), 6, "boot B, just under R");
    boot.set(Some(BOOT_B), Some(RETENTION_NS));
    refused(
        put_trust(p, TRUST_KEY, 5, 6),
        err::ERR_REVISION_CONFLICT,
        "boot B at R: fresh",
    );
}

/// Fail to keep (XO and SEAM-20 owner, 10 November 2026), through the trust route. DENY of expiry: a record written
/// while the boot ID could not be read is unstamped and still replays at any later clock; a stamped record still
/// replays while the boot ID cannot be read now; a record on a host whose node is not the journal's never expires.
/// 1,024 legacy unstamped records keep the capacity full at any clock (`MGT_LOCAL_PERSIST_FAILED`).
#[test]
fn ct_mgt_10_trust_put_fail_to_keep() {
    use crate::mgmt::idempotency::{FakeBoot, RETENTION_NS, Retention};
    let late = 10 * RETENTION_NS;
    // written with an unreadable boot ID: unstamped, kept
    let d = tmp("trust-keep-unreadable");
    seed_trust(&d.0, &[trust_record_at(5)], BUDGETS);
    let boot = FakeBoot::at(BOOT_A, HOUR_NS);
    boot.set(None, Some(HOUR_NS));
    let (h, _, _) = trust_host_with(&d.0, BUDGETS, retention_on(&boot));
    let p = h.packages.as_ref().unwrap();
    applied(put_trust(p, TRUST_KEY, 5, 6), 6, "PUT without a boot ID");
    assert_eq!(idempotency_records(&journal_frames(&h))[0].boot, None);
    boot.set(Some(BOOT_A), Some(late));
    replayed(
        put_trust(p, TRUST_KEY, 5, 6),
        6,
        "unstamped record, late clock",
    );
    // a stamped record, read while the boot ID is unreadable
    let key2 = "trust-put-key-0000000002";
    applied(put_trust(p, key2, 6, 7), 7, "stamped PUT");
    boot.set(None, Some(late + late));
    replayed(put_trust(p, key2, 6, 7), 7, "boot ID unreadable now");
    boot.set(Some(BOOT_A), None);
    replayed(put_trust(p, key2, 6, 7), 7, "boot clock unreadable now");
    drop(h);

    // a host whose node is not the journal's: never expired
    let d = tmp("trust-keep-foreign");
    seed_trust(&d.0, &[trust_record_at(5)], BUDGETS);
    let boot = FakeBoot::at(BOOT_A, HOUR_NS);
    let foreign = Retention::new(
        boot.clone(),
        [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7f],
    );
    assert_ne!(
        [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7f],
        *node().as_bytes()
    );
    let (h, _, _) = trust_host_with(&d.0, BUDGETS, foreign);
    let p = h.packages.as_ref().unwrap();
    applied(put_trust(p, TRUST_KEY, 5, 6), 6, "PUT");
    boot.advance(late);
    replayed(put_trust(p, TRUST_KEY, 5, 6), 6, "foreign node, late clock");
    drop(h);

    // 1,024 legacy unstamped records fill the capacity at any clock
    let d = tmp("trust-keep-legacy");
    seed_trust(&d.0, &[trust_record_at(5)], BUDGETS);
    seed_batches(&d.0, &idempotency_batches(1024, None), BUDGETS);
    let boot = FakeBoot::at(BOOT_B, late);
    let (h, _, _) = trust_host_with(&d.0, BUDGETS, retention_on(&boot));
    refused(
        put_trust(h.packages.as_ref().unwrap(), TRUST_KEY, 5, 6),
        mgt::MGT_LOCAL_PERSIST_FAILED,
        "1,024 legacy records",
    );
}

/// The review's HIGH, pinned (trust half). DENY: 1,024 records one nanosecond short of `R` fill the capacity, and the
/// PUT is `MGT_LOCAL_PERSIST_FAILED` with nothing applied. ALLOW: once they have expired the PUT succeeds again.
#[test]
fn ct_mgt_10_trust_put_succeeds_after_1024_expired_records() {
    use crate::mgmt::idempotency::{FakeBoot, RETENTION_NS};
    let d = tmp("trust-1024-expired");
    seed_trust(&d.0, &[trust_record_at(5)], BUDGETS);
    seed_batches(
        &d.0,
        &idempotency_batches(
            1024,
            Some(nv_stx_mgmt_api::idempotency::BootStamp {
                boot_id: BOOT_A,
                boottime_ns: 0,
            }),
        ),
        BUDGETS,
    );
    let boot = FakeBoot::at(BOOT_A, RETENTION_NS - 1);
    let (h, _, _) = trust_host_with(&d.0, BUDGETS, retention_on(&boot));
    let p = h.packages.as_ref().unwrap();
    let before = journal_frames(&h).len();
    refused(
        put_trust(p, TRUST_KEY, 5, 6),
        mgt::MGT_LOCAL_PERSIST_FAILED,
        "1,024 unexpired records",
    );
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    boot.advance(1);
    applied(
        put_trust(p, "trust-put-key-0000000002", 5, 6),
        6,
        "after the 1,024 expired",
    );
}

/// Brief test 4: bounded under a long run. 5,000 successful trust PUTs in ten rounds of 500, the boot clock moving
/// past `R` between rounds: none is refused (`MGT_LOCAL_PERSIST_FAILED` never), and the unexpired count never passes
/// one round's 500. Journal bytes are not asserted: expired rows are not deleted (the byte bound is owed to a SEAM-19
/// fold rule and the compaction caller), so the journal here has room for the run.
#[test]
fn ct_mgt_10_five_thousand_trust_puts_never_fill_the_capacity() {
    use crate::mgmt::idempotency::{FakeBoot, RETENTION_NS, live_usage};
    const ROUNDS: u64 = 10;
    const PER_ROUND: u64 = 500;
    let big = Budgets {
        journal: 64 << 20,
        audit: 64 << 20,
        reserve: 1 << 20,
    };
    let d = tmp("trust-5000");
    seed_trust(&d.0, &[trust_record_at(1)], big);
    let boot = FakeBoot::at(BOOT_A, HOUR_NS);
    let (h, _, _) = trust_host_with(&d.0, big, retention_on(&boot));
    let p = h.packages.as_ref().unwrap();
    let mut generation = 1u64;
    let mut max_live = 0usize;
    for round in 0..ROUNDS {
        for i in 0..PER_ROUND {
            let key = format!("trust-load-{round:03}-{i:06}");
            applied(
                put_trust(p, &key, generation, generation + 1),
                generation + 1,
                &key,
            );
            generation += 1;
        }
        let at = retention_on(&boot).at(Some(*node().as_bytes()));
        let (live, _) = live_usage(&p.idem_decoded, &journal_frames(&h), &at);
        assert_eq!(
            live as u64, PER_ROUND,
            "round {round}: only this round's records are unexpired"
        );
        max_live = max_live.max(live);
        boot.advance(RETENTION_NS);
    }
    assert_eq!(generation, 1 + ROUNDS * PER_ROUND, "5,000 applied");
    assert!(max_live <= 500, "{max_live}");
    assert_eq!(
        idempotency_records(&journal_frames(&h)).len() as u64,
        ROUNDS * PER_ROUND,
        "every record is still in the journal (no delete rows)"
    );
}

/// A `0x8011` payload of [`admissible_policy_json`] at `generation`.
fn trust_record_at(generation: u64) -> Vec<u8> {
    let json = admissible_policy_json(generation);
    let policy = TrustPolicy::from_json(&json).unwrap();
    crate::mgmt::trust_record::encode_trust_record(&json, &policy).unwrap()
}

/// [`trust_host`] over a journal seeded first with `records`, one `0x8011` batch each, so the packages host folds
/// them at start.
fn trust_host_seeded(d: &Path, records: &[Vec<u8>]) -> (Arc<ClaimHost>, PathBuf, PathBuf) {
    seed_trust(d, records, BUDGETS);
    trust_host(d)
}

/// Appends one `0x8011` batch per record of `records` to the journal in `d`.
fn seed_trust(d: &Path, records: &[Vec<u8>], budgets: Budgets) {
    use crate::mgmt::trust_record::{PAYLOAD_VERSION, RECORD_TYPE};
    let batches: Vec<Vec<(u16, u16, Vec<u8>)>> = records
        .iter()
        .map(|r| vec![(RECORD_TYPE, PAYLOAD_VERSION, r.clone())])
        .collect();
    seed_batches(d, &batches, budgets);
}

/// Appends `batches` to the journal in `d`, one batch each.
fn seed_batches(d: &Path, batches: &[Vec<(u16, u16, Vec<u8>)>], budgets: Budgets) {
    let mut s = Store::open_settled_with(&d.join("journal"), *node().as_bytes(), budgets).unwrap();
    let j: &mut dyn Journal = &mut s;
    for b in batches {
        j.append_batch(b).unwrap();
    }
}

/// S6-R23 ALLOW: with two `0x8011` records (gen 5, then gen 6) the latest is the effective policy, `source` journal,
/// for both the view and the verifier; the operator file (gen 7) and the built-in anchors (gen 3) on disk are ignored.
/// A durable append's `set_journal_trust` replaces it (gen 8).
#[test]
fn the_latest_journal_trust_record_is_the_policy_and_the_file_is_ignored() {
    let d = tmp("trust-journal");
    let (h, operator, builtin) = trust_host_seeded(&d.0, &[trust_record_at(5), trust_record_at(6)]);
    fs::write(&operator, admissible_policy_json(7)).unwrap();
    fs::write(&builtin, admissible_policy_json(3)).unwrap();
    let (_, admin) = tokens(&h);
    let (status, head, body) = trust_get(&h, Some(&admin));
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!(
        (&v["source"], &v["generation"], &v["revision"]),
        (
            &serde_json::json!("journal"),
            &serde_json::json!("6"),
            &serde_json::json!("6")
        ),
        "{body}"
    );
    assert!(head.contains("etag: \"6\"\r\n"), "{head}");
    // the verifier's own source is the same record
    let p = h.packages.as_ref().unwrap();
    let (source, policy) = p.effective_trust();
    assert_eq!(
        (source, policy.map(|p| p.generation)),
        (TrustSource::Journal, Some(6))
    );
    // the file chain alone would have given the operator file
    assert_eq!(
        load_trust(&operator, Some(&builtin)).map(|p| p.generation),
        Some(7)
    );
    // S6h-2's hook: after a durable append the held record is replaced
    let json8 = admissible_policy_json(8);
    p.set_journal_trust(json8.clone(), TrustPolicy::from_json(&json8).unwrap());
    let (_, head, body) = trust_get(&h, Some(&admin));
    assert_eq!(json(&body)["generation"], serde_json::json!("8"), "{body}");
    assert!(head.contains("etag: \"8\"\r\n"), "{head}");
}

/// S6-R23 DENY (fail closed): the latest `0x8011` record is corrupt (key 3 is not the SHA-256 of key 1). Neither the
/// earlier valid gen 5 record nor the valid operator file (gen 7) nor the built-in anchors (gen 3) comes back: the
/// view is `source` none with no generation and no ETag, and the verifier has no policy.
#[test]
fn a_corrupt_latest_journal_trust_record_is_no_policy_never_a_fallback() {
    let d = tmp("trust-journal-corrupt");
    let mut bad = trust_record_at(6);
    *bad.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        crate::mgmt::trust_record::decode_trust_record(&bad, 1)
            .unwrap_err()
            .class(),
        "Digest"
    );
    let (h, operator, builtin) = trust_host_seeded(&d.0, &[trust_record_at(5), bad]);
    fs::write(&operator, admissible_policy_json(7)).unwrap();
    fs::write(&builtin, admissible_policy_json(3)).unwrap();
    // PRESERVE: the file and the older record are each a valid policy on their own
    assert_eq!(
        load_trust(&operator, Some(&builtin)).map(|p| p.generation),
        Some(7)
    );
    let (_, admin) = tokens(&h);
    let (status, head, body) = trust_get(&h, Some(&admin));
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!(v["source"], serde_json::json!("none"), "{body}");
    // S6i C5: the view names why (the latest record does not decode) and which record (its journal seq)
    assert_eq!(
        v["unavailable_reason"],
        serde_json::json!("latest_record_unreadable")
    );
    assert_eq!(
        v["latest_record_seq"],
        serde_json::json!(latest_trust_seq(&h)),
        "{body}"
    );
    assert!(
        v["generation"].is_null() && v["revision"].is_null(),
        "{body}"
    );
    for g in ["\"5\"", "\"7\"", "\"3\""] {
        assert!(!body.contains(g) && !head.contains(g), "{g}: {head}{body}");
    }
    assert!(!head.contains("etag"), "{head}");
    // the verifier side: no policy
    let p = h.packages.as_ref().unwrap();
    let (source, policy) = p.effective_trust();
    assert_eq!(source, TrustSource::None);
    assert!(policy.is_none());
}

/// The journal seq of the latest `0x8011` frame in `h`'s host journal.
fn latest_trust_seq(h: &Arc<ClaimHost>) -> u64 {
    journal_frames(h)
        .iter()
        .rev()
        .find(|f| f.record_type == crate::mgmt::trust_record::RECORD_TYPE)
        .map(|f| f.seq)
        .unwrap()
}

/// S6i C5 DENY (a default build): the latest `0x8011` record is a fixture-class policy, which decodes but which no
/// card build may verify under (SEAM-19 INV-DEP-52). The view is `source` none with `unavailable_reason`
/// latest_record_inadmissible and that record's journal seq, without a generation or an ETag; the earlier valid
/// gen 5 record never comes back, and the verifier has no policy.
#[cfg(not(feature = "bed-probe-root"))]
#[test]
fn an_inadmissible_latest_journal_trust_record_names_its_reason_and_seq() {
    let d = tmp("trust-journal-inadmissible");
    let mut fx = json(&String::from_utf8(fixture("policy-fixture.json")).unwrap());
    fx["generation"] = serde_json::json!(6);
    let fx = serde_json::to_vec(&fx).unwrap();
    let policy = TrustPolicy::from_json(&fx).unwrap();
    assert_eq!(policy.policy_class, nv_stx_package::PolicyClass::Fixture);
    assert!(!admissible_policy(&policy));
    let record = crate::mgmt::trust_record::encode_trust_record(&fx, &policy).unwrap();
    // PRESERVE: the record decodes (it is inadmissible, not unreadable)
    assert!(crate::mgmt::trust_record::decode_trust_record(&record, 1).is_ok());
    let (h, _, _) = trust_host_seeded(&d.0, &[trust_record_at(5), record]);
    let seq = latest_trust_seq(&h);
    let (_, admin) = tokens(&h);
    let (status, head, body) = trust_get(&h, Some(&admin));
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!(v["source"], serde_json::json!("none"), "{body}");
    assert_eq!(
        v["unavailable_reason"],
        serde_json::json!("latest_record_inadmissible"),
        "{body}"
    );
    assert_eq!(v["latest_record_seq"], serde_json::json!(seq), "{body}");
    assert!(
        v["generation"].is_null() && v["revision"].is_null() && v["policy_class"].is_null(),
        "{body}"
    );
    for g in ["\"5\"", "\"6\""] {
        assert!(!body.contains(g) && !head.contains(g), "{g}: {head}{body}");
    }
    assert!(!head.contains("etag"), "{head}");
    let (source, policy) = h.packages.as_ref().unwrap().effective_trust();
    assert_eq!(source, TrustSource::None);
    assert!(policy.is_none());
}

fn reservation(kind: &str, version: &str, digest: &str, size: usize) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "artifact_kind": kind,
        "release": {"package_id": "nv-stx-fixture", "release_id": "fixture-0.3.0", "version": version},
        "expected_digest": digest,
        "total_size": size,
    }))
    .unwrap()
}

fn reserve(h: &Arc<ClaimHost>, token: &str, key: &str, body: &[u8]) -> (u16, String) {
    let (s, _, b) = ask(
        h,
        request(
            "POST",
            UPLOADS_PATH,
            Some(token),
            &format!("idempotency-key: {key}\r\n"),
            body,
        ),
    );
    (s, b)
}

fn put(
    h: &Arc<ClaimHost>,
    token: &str,
    id: &str,
    offset: usize,
    bytes: &[u8],
    digest: Option<String>,
) -> (u16, String) {
    let d = digest.unwrap_or_else(|| hex(&sha256(bytes)));
    let (s, _, b) = ask(
        h,
        request(
            "PUT",
            &format!("{UPLOADS_PATH}/{id}/chunks/{offset}"),
            Some(token),
            &format!("{CHUNK_SHA256_HEADER}: {d}\r\n"),
            bytes,
        ),
    );
    (s, b)
}

fn get(h: &Arc<ClaimHost>, token: &str, id: &str) -> (u16, String) {
    let (s, _, b) = ask(
        h,
        request("GET", &format!("{UPLOADS_PATH}/{id}"), Some(token), "", b""),
    );
    (s, b)
}

fn complete(h: &Arc<ClaimHost>, token: &str, id: &str) -> (u16, String) {
    let (s, _, b) = ask(
        h,
        request(
            "POST",
            &format!("{UPLOADS_PATH}/{id}/complete"),
            Some(token),
            "idempotency-key: ik_complete_0123456789\r\n",
            b"",
        ),
    );
    (s, b)
}

/// Polls until the session leaves `completing`.
fn settled(h: &Arc<ClaimHost>, token: &str, id: &str) -> serde_json::Value {
    for _ in 0..500 {
        let (s, b) = get(h, token, id);
        assert_eq!(s, 200, "{b}");
        let v = json(&b);
        if v["state"] != "completing" {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("verification did not settle");
}

/// Reserves, uploads in two chunks and completes `artifact`; returns the settled session.
fn upload(
    h: &Arc<ClaimHost>,
    token: &str,
    key: &str,
    reservation: &[u8],
    artifact: &[u8],
) -> serde_json::Value {
    let (s, b) = reserve(h, token, key, reservation);
    assert_eq!(s, 201, "{b}");
    let id = json(&b)["upload_id"].as_str().unwrap().to_owned();
    let half = artifact.len() / 2;
    assert_eq!(put(h, token, &id, 0, &artifact[..half], None).0, 200);
    let (s, b) = put(h, token, &id, half, &artifact[half..], None);
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        json(&b)["received"],
        serde_json::json!([{"start": 0, "end": artifact.len()}])
    );
    let (s, b) = complete(h, token, &id);
    assert_eq!(s, 202, "{b}");
    settled(h, token, &id)
}

/// The staged trees (and anything else but a kept manifest) in `packages/staged`, sorted.
fn staged(d: &Path) -> Vec<String> {
    staged_entries(d, false)
}

/// The kept manifests (`<digest>.manifest.json`) in `packages/staged`, sorted.
fn staged_manifests(d: &Path) -> Vec<String> {
    staged_entries(d, true)
}

fn staged_entries(d: &Path, manifests: bool) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(d.join("packages/staged"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(staged_manifest::SUFFIX) == manifests)
        .collect();
    v.sort();
    v
}

/// The journal's `0x0040` records in order, each with the `0x0031` state of the frame just before it (its batch).
fn op_frames(h: &Arc<ClaimHost>) -> Vec<(OperationRecord, Option<ProgressState>)> {
    use nv_stx_mgmt_api::operation as op;
    let p = h.packages.as_ref().unwrap();
    let j = p.journal.lock().unwrap();
    let frames = j.frames();
    frames
        .iter()
        .enumerate()
        .filter(|(_, f)| f.record_type == op::RECORD_TYPE)
        .map(|(i, f)| {
            let rec = op::decode_operation_record(&f.payload, f.payload_version).unwrap();
            let before = i
                .checked_sub(1)
                .map(|k| &frames[k])
                .filter(|b| b.record_type == progress::RECORD_TYPE)
                .and_then(|b| progress::decode(&b.payload, b.payload_version).ok())
                .map(|r| r.state);
            (rec, before)
        })
        .collect()
}

fn op_get(h: &Arc<ClaimHost>, token: Option<&str>, op: &str) -> (u16, String) {
    let (s, _, b) = ask(
        h,
        request("GET", &format!("/v1/operations/{op}"), token, "", b""),
    );
    (s, b)
}

fn op_ids(h: &Arc<ClaimHost>, token: &str) -> Vec<String> {
    let (s, _, b) = ask(h, request("GET", "/v1/operations", Some(token), "", b""));
    assert_eq!(s, 200, "{b}");
    json(&b)["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["id"].as_str().unwrap().to_owned())
        .collect()
}

/// S1.6 S6-R15/R16. ALLOW: the first complete answers 202 naming one minted operation (body `operation_id`, `Location`),
/// whose running rev 1 is journalled in the session's completing batch and whose succeeded rev 2 follows verification;
/// node.admin reads and lists it; a repeated complete names the same operation; after a restart it is served with the
/// same ID and terminal state. DENY: no session is the 401; a malformed or unknown ID, and for another principal that
/// is not node.admin the operation itself, are the concealed 404 and absent from its list.
#[test]
fn upload_complete_creates_one_operation_served_across_a_restart() {
    let d = tmp("operations");
    let artifact = fixture("valid-signed-fixture.nvx");
    let target = |id: &str| format!("{UPLOADS_PATH}/{id}");
    // the fixture key is trusted only in a bed-probe-root build; elsewhere the verification fails and rev 2 is
    // failed with the outcome's detail code, so each build proves one terminal path
    let signed = cfg!(feature = "bed-probe-root");
    let (session_state, op_state, progress_state, wire_state) = if signed {
        (
            "verified",
            OperationState::Succeeded,
            ProgressState::Verified,
            "succeeded",
        )
    } else {
        (
            "failed",
            OperationState::Failed,
            ProgressState::Failed,
            "failed",
        )
    };
    let (id, op) = {
        let h = host(&d.0, card_facts());
        let (restricted, admin) = tokens(&h);
        let (s, b) = reserve(
            &h,
            &admin,
            "ik_operation_0123456789",
            &reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len()),
        );
        assert_eq!(s, 201, "{b}");
        let id = json(&b)["upload_id"].as_str().unwrap().to_owned();
        assert!(json(&b).get("operation_id").is_none(), "{b}");
        assert_eq!(put(&h, &admin, &id, 0, &artifact, None).0, 200);
        let (s, head, b) = ask(
            &h,
            request(
                "POST",
                &format!("{UPLOADS_PATH}/{id}/complete"),
                Some(&admin),
                "idempotency-key: ik_complete_0123456789\r\n",
                b"",
            ),
        );
        assert_eq!(s, 202, "{b}");
        let op = json(&b)["operation_id"]
            .as_str()
            .expect("the 202 names its operation")
            .to_owned();
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("location: /v1/operations/{op}")),
            "{head}"
        );
        let v = settled(&h, &admin, &id);
        assert_eq!(v["state"], session_state, "{v}");
        // rev 1 running in the completing batch, rev 2 the outcome in its batch; one operation, never derived from
        // the upload
        let recs = op_frames(&h);
        assert_eq!(recs.len(), 2, "{recs:?}");
        assert_eq!(
            (recs[0].0.state, recs[0].0.rev, recs[0].1),
            (OperationState::Running, 1, Some(ProgressState::Completing))
        );
        assert_eq!(
            (recs[1].0.state, recs[1].0.rev, recs[1].1),
            (op_state, 2, Some(progress_state))
        );
        assert_eq!(recs[1].0.error_detail_code.is_some(), !signed, "{recs:?}");
        assert!(recs.iter().all(|(r, _)| r.operation_id.to_text() == op
            && r.target == target(&id)
            && r.operation_id.as_bytes()[..]
                != PackageUploadId::parse_text(&id).unwrap().as_bytes()[..]));
        let (s, b) = op_get(&h, Some(&admin), &op);
        assert_eq!(s, 200, "{b}");
        let o = json(&b);
        assert_eq!(
            (
                o["state"].as_str(),
                o["kind"].as_str(),
                o["target"]["href"].as_str(),
                o["cancellable"].as_bool()
            ),
            (
                Some(wire_state),
                Some("upload_complete"),
                Some(target(&id).as_str()),
                Some(false)
            ),
            "{o}"
        );
        assert!(
            o["initiated_by"].is_string() && o["finished_at"].is_string(),
            "{o}"
        );
        assert_eq!(o["error"]["detail_code"].is_string(), !signed, "{o}");
        assert_eq!(op_ids(&h, &admin), vec![op.clone()]);
        // a repeated complete names the same operation, and journals nothing new
        let (s, b) = complete(&h, &admin, &id);
        assert_eq!(
            (s, json(&b)["operation_id"].as_str()),
            (202, Some(op.as_str()))
        );
        assert_eq!(op_frames(&h).len(), 2);
        // DENY: no session; a malformed and an unknown ID
        assert_eq!(op_get(&h, None, &op).0, 401);
        // the concealed 404 is the router's answer to an unknown route: no detail_code (SEAM-20 INV-ERR-06)
        let concealed = |(s, b): (u16, String)| s == 404 && json(&b).get("detail_code").is_none();
        assert!(concealed(op_get(&h, Some(&admin), "op_not-an-id")));
        let unknown = OperationId::from_bytes([0x11; 16]).unwrap().to_text();
        assert!(concealed(op_get(&h, Some(&admin), &unknown)));
        // DENY: another principal that is not node.admin neither reads nor lists it; ALLOW: node.admin does
        let p = h.packages.as_ref().unwrap();
        let other = PrincipalId::from_bytes([0x5a; 16]).unwrap();
        let op_id = OperationId::parse_text(&op).unwrap();
        assert!(p.operation(other, false, &op_id).is_none());
        assert!(p.operations(other, false).unwrap().is_empty());
        assert!(p.operation(other, true, &op_id).is_some());
        // ALLOW over HTTP: the claim's restricted session is not node.admin but is the initiator's own principal (the
        // claim's `admin` account), so the initiator filter shows it its operation; another principal's DENY is the
        // store check above (no second account can be made over HTTP in this harness)
        let (s, b) = op_get(&h, Some(&restricted), &op);
        assert_eq!(s, 200, "{b}");
        assert_eq!(op_ids(&h, &restricted), vec![op.clone()]);
        (id, op)
    };
    // the restart: the operation is recovered from its 0x0040 records, served with the same ID and terminal state
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    let (s, b) = op_get(&h, Some(&admin), &op);
    assert_eq!(s, 200, "{b}");
    assert_eq!(json(&b)["state"], wire_state, "{b}");
    // the session relink and the replayed complete are proven on the verified path only: after a restart the failed
    // session's view carries no operation_id (S6e-3 finding, left open in the report)
    if signed {
        assert_eq!(
            json(&get(&h, &admin, &id).1)["operation_id"].as_str(),
            Some(op.as_str())
        );
        let (s, b) = complete(&h, &admin, &id);
        assert_eq!(
            (s, json(&b)["operation_id"].as_str()),
            (202, Some(op.as_str()))
        );
    }
    assert_eq!(op_ids(&h, &admin), vec![op]);
    // a terminal operation needs no reconciliation: no rev was added at start
    assert_eq!(op_frames(&h).len(), 2);
}

/// S1.6 S6-R16 restart (SEAM-17 §3.7). A running operation whose upload session replays neither verified nor failed
/// (here: open) becomes `awaiting_reconciliation` at start, journalled as its rev 2 and served so; a second restart
/// adds no rev. PRESERVE: a terminal operation is untouched (`upload_complete_creates_one_operation_served_across_a_restart`).
#[test]
fn a_restart_leaves_an_unsettled_operation_awaiting_reconciliation() {
    let d = tmp("operations-reconcile");
    let artifact = fixture("valid-signed-fixture.nvx");
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len());
    let (id, op) = {
        let h = host(&d.0, card_facts());
        let (_, admin) = tokens(&h);
        let id = reserved(&h, &admin, "ik_reconcile_0123456789", &body);
        assert_eq!(
            put(&h, &admin, &id, 0, &artifact[..artifact.len() / 2], None).0,
            200
        );
        // a crash after a running rev 1 was journalled, with the session's outcome never recorded
        let upload = PackageUploadId::parse_text(&id).unwrap();
        let rec = ops::mint(
            &upload,
            PrincipalId::from_bytes([0x5a; 16]).unwrap(),
            None,
            nv_stx_types::generation::DevelopmentEpoch::new(1).unwrap(),
            NOW_MS,
        )
        .unwrap();
        let p = h.packages.as_ref().unwrap();
        p.journal
            .lock()
            .unwrap()
            .append_batch(&[ops::entry(&rec).unwrap()])
            .unwrap();
        (id, rec.operation_id.to_text())
    };
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    assert_eq!(json(&get(&h, &admin, &id).1)["state"], "open");
    let (s, b) = op_get(&h, Some(&admin), &op);
    assert_eq!(s, 200, "{b}");
    assert_eq!(json(&b)["state"], "awaiting_reconciliation", "{b}");
    assert!(json(&b).get("finished_at").is_none(), "{b}");
    let recs = op_frames(&h);
    assert_eq!(
        recs.iter()
            .map(|(r, _)| (r.state, r.rev))
            .collect::<Vec<_>>(),
        vec![
            (OperationState::Running, 1),
            (OperationState::AwaitingReconciliation, 2)
        ]
    );
    drop(h);
    // a second restart: already awaiting reconciliation, so nothing is added
    let h = host(&d.0, card_facts());
    assert_eq!(op_frames(&h).len(), 2);
    let admin = login(&h);
    assert_eq!(op_ids(&h, &admin), vec![op]);
}

/// The journal's `0x0040` records whose key 1 names `id`, decodable or not.
fn op_records_of(h: &Arc<ClaimHost>, id: &OperationId) -> usize {
    use nv_stx_mgmt_api::operation as op;
    let p = h.packages.as_ref().unwrap();
    let j = p.journal.lock().unwrap();
    j.frames()
        .iter()
        .filter(|f| {
            f.record_type == op::RECORD_TYPE && op::operation_id_of(&f.payload) == Some(*id)
        })
        .count()
}

/// S1.6 S6-R18 amended (MED-1, XO 8 Nov: "a defined error state, never an older revision"). DENY: operation A has a
/// valid running rev 1 and then an undecodable rev 2 (the same payload framed as payload_version 2, key 1 still A's
/// ID); after a restart node.admin's GET of A is 500 `ERR_INTERNAL` whose body is not the rev 1 operation, A is absent
/// from the list, its initiator (the store check) gets the error and another principal the concealed 404, and start
/// journals no new `0x0040` record for A (no reconciliation of a corrupt operation). ALLOW: a valid running operation
/// B in the same journal is still reconciled (rev 2 `awaiting_reconciliation`), listed and served (200).
#[test]
fn a_corrupt_operation_is_an_error_never_an_older_rev() {
    let d = tmp("operations-corrupt");
    let initiator = PrincipalId::from_bytes([0x5a; 16]).unwrap();
    let epoch = nv_stx_types::generation::DevelopmentEpoch::new(1).unwrap();
    let mint = |b: u8| {
        ops::mint(
            &PackageUploadId::from_bytes([b; 16]).unwrap(),
            initiator,
            None,
            epoch,
            NOW_MS,
        )
        .unwrap()
    };
    let (a, b) = (mint(0x21), mint(0x22));
    {
        let h = host(&d.0, card_facts());
        let _ = tokens(&h);
        let p = h.packages.as_ref().unwrap();
        let mut journal = p.journal.lock().unwrap();
        let (ty, version, payload) = ops::entry(&a).unwrap();
        assert_eq!(version, 1);
        journal
            .append_batch(&[(ty, version, payload.clone())])
            .unwrap();
        journal.append_batch(&[ops::entry(&b).unwrap()]).unwrap();
        // A's rev 2: undecodable (payload_version 2), but key 1 still names A
        assert!(nv_stx_mgmt_api::operation::decode_operation_record(&payload, 2).is_err());
        journal.append_batch(&[(ty, 2, payload)]).unwrap();
    }
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    let (a_id, b_id) = (a.operation_id, b.operation_id);
    // DENY: node.admin gets the defined error, never the rev 1 operation
    let (s, body) = op_get(&h, Some(&admin), &a_id.to_text());
    assert_eq!(s, 500, "{body}");
    assert_eq!(detail(&body), "ERR_INTERNAL", "{body}");
    let v = json(&body);
    assert!(
        v.get("state").is_none() && v.get("kind").is_none() && v.get("target").is_none(),
        "{body}"
    );
    assert!(!body.contains("running"), "{body}");
    // DENY: the list lacks A; start journalled nothing for A (rev 1 and the corrupt rev 2 only)
    assert!(!op_ids(&h, &admin).contains(&a_id.to_text()));
    assert_eq!(op_records_of(&h, &a_id), 2);
    let p = h.packages.as_ref().unwrap();
    assert!(
        p.operations(initiator, true)
            .unwrap()
            .iter()
            .all(|r| r.operation_id != a_id)
    );
    // the initiator of A's last decodable rev gets the error; any other non-admin the concealed 404 (None)
    assert!(matches!(
        p.operation(initiator, false, &a_id),
        Some(Err(()))
    ));
    let other = PrincipalId::from_bytes([0x5b; 16]).unwrap();
    assert!(p.operation(other, false, &a_id).is_none());
    assert!(matches!(p.operation(other, true, &a_id), Some(Err(()))));
    // ALLOW: B is reconciled once (its session is gone), listed and served
    assert_eq!(op_records_of(&h, &b_id), 2);
    let (s, body) = op_get(&h, Some(&admin), &b_id.to_text());
    assert_eq!(s, 200, "{body}");
    assert_eq!(json(&body)["state"], "awaiting_reconciliation", "{body}");
    assert_eq!(op_ids(&h, &admin), vec![b_id.to_text()]);
    drop(h);
    // a second restart: still the error for A, still nothing appended for A or B
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    assert_eq!(op_get(&h, Some(&admin), &a_id.to_text()).0, 500);
    assert_eq!((op_records_of(&h, &a_id), op_records_of(&h, &b_id)), (2, 2));
}

/// WP-D1-18 slice 2 (XO-raised HIGH): `GET /v1/recovery/evidence` never hides a corrupt operation behind
/// `available: true`. On the bed of `a_corrupt_operation_is_an_error_never_an_older_rev` (A corrupt, B valid), the
/// pending-operations section is available and lists A in `corrupt_operations` by id with `corrupt: true` and
/// `corrupt_count` "1", with nothing of A's record (no kind, state or target); A is not among the pending operations
/// and the valid B is.
#[test]
fn recovery_evidence_lists_a_corrupt_operation_by_id_only() {
    use nv_stx_mgmt_api::recovery::EvidenceSection;
    let d = tmp("evidence-corrupt");
    let initiator = PrincipalId::from_bytes([0x5a; 16]).unwrap();
    let epoch = nv_stx_types::generation::DevelopmentEpoch::new(1).unwrap();
    let mint = |b: u8| {
        ops::mint(
            &PackageUploadId::from_bytes([b; 16]).unwrap(),
            initiator,
            None,
            epoch,
            NOW_MS,
        )
        .unwrap()
    };
    let (a, b) = (mint(0x31), mint(0x32));
    {
        let h = host(&d.0, card_facts());
        let _ = tokens(&h);
        let p = h.packages.as_ref().unwrap();
        let mut journal = p.journal.lock().unwrap();
        let (ty, _, payload) = ops::entry(&a).unwrap();
        journal.append_batch(&[(ty, 1, payload.clone())]).unwrap();
        journal.append_batch(&[ops::entry(&b).unwrap()]).unwrap();
        // A's rev 2: undecodable (payload_version 2), but key 1 still names A
        journal.append_batch(&[(ty, 2, payload)]).unwrap();
    }
    let h = host(&d.0, card_facts());
    let (a_id, b_id) = (a.operation_id.to_text(), b.operation_id.to_text());
    let EvidenceSection::Available(p) = crate::recovery::evidence::pending_operations(&h) else {
        panic!("the pending operations section is not available");
    };
    assert_eq!(p.corrupt_count, "1");
    assert_eq!(p.corrupt_operations.len(), 1);
    assert_eq!(p.corrupt_operations[0].id, a_id);
    assert!(p.corrupt_operations[0].corrupt);
    assert!(p.operations.iter().all(|o| o.id != a_id));
    assert!(p.operations.iter().any(|o| o.id == b_id));
    // by id only: the serialized corrupt entry is exactly {id, corrupt}
    let v = serde_json::to_value(&p.corrupt_operations[0]).unwrap();
    assert_eq!(v, serde_json::json!({ "id": a_id, "corrupt": true }));
}

/// Every `0x0040` record in the journal, decodable or not.
fn op_record_count(h: &Arc<ClaimHost>) -> usize {
    use nv_stx_mgmt_api::operation as op;
    let p = h.packages.as_ref().unwrap();
    let j = p.journal.lock().unwrap();
    j.frames()
        .iter()
        .filter(|f| f.record_type == op::RECORD_TYPE)
        .count()
}

/// `POST .../complete` with the response head: (status, head, body).
fn complete_with_head(h: &Arc<ClaimHost>, token: &str, id: &str) -> (u16, String, String) {
    ask(
        h,
        request(
            "POST",
            &format!("{UPLOADS_PATH}/{id}/complete"),
            Some(token),
            "idempotency-key: ik_complete_0123456789\r\n",
            b"",
        ),
    )
}

/// Asserts a 202 complete names no operation (no body `operation_id`, no `Location`), and that the settled session
/// names none either.
fn completes_without_an_operation(h: &Arc<ClaimHost>, token: &str, id: &str) {
    let (s, head, b) = complete_with_head(h, token, id);
    assert_eq!(s, 202, "{b}");
    assert!(json(&b)["operation_id"].is_null(), "{b}");
    assert!(
        !head.to_ascii_lowercase().contains("\r\nlocation:"),
        "{head}"
    );
    let v = settled(h, token, id);
    assert!(v["operation_id"].is_null(), "{v}");
}

/// Reserves an upload session and sends all of `artifact` without completing it; returns its ID.
fn received(h: &Arc<ClaimHost>, token: &str, key: &str, body: &[u8], artifact: &[u8]) -> String {
    let id = reserved(h, token, key, body);
    let half = artifact.len() / 2;
    assert_eq!(put(h, token, &id, 0, &artifact[..half], None).0, 200);
    let (s, b) = put(h, token, &id, half, &artifact[half..], None);
    assert_eq!(s, 200, "{b}");
    id
}

/// S1.6 S6-R18b (owner, 8 Nov; S6f review MED-1). DENY: the journal holds a valid operation A (rev 1 running, rev 2
/// succeeded), then one `0x0040` record whose payload is not CBOR, so its key 1 names no operation. After a restart the
/// store is unreadable: node.admin's GET of A is 500 `ERR_INTERNAL` whose body is neither A's running nor its succeeded
/// state, an unknown ID is the same 500, no session is still the 401, the list is 500 (store check: for a non-admin
/// too), start appends no `0x0040` record, and a new upload's complete answers 202 with no `operation_id` and no
/// `Location`, adding no `0x0040` record through verification. ALLOW: the same journal before the bad record serves A
/// as 200 succeeded.
#[test]
fn an_unreadable_operations_store_fails_closed() {
    use nv_stx_mgmt_api::operation as op;
    let d = tmp("operations-unreadable");
    let artifact = fixture("valid-signed-fixture.nvx");
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len());
    let initiator = PrincipalId::from_bytes([0x5a; 16]).unwrap();
    let a = ops::mint(
        &PackageUploadId::from_bytes([0x21; 16]).unwrap(),
        initiator,
        None,
        nv_stx_types::generation::DevelopmentEpoch::new(1).unwrap(),
        NOW_MS,
    )
    .unwrap();
    let a2 = ops::next(&a, OperationState::Succeeded, None, NOW_MS + 1);
    let a_id = a.operation_id.to_text();
    let id = {
        let h = host(&d.0, card_facts());
        let (_, admin) = tokens(&h);
        let id = received(&h, &admin, "ik_unreadable_0123456789", &body, &artifact);
        let p = h.packages.as_ref().unwrap();
        let mut journal = p.journal.lock().unwrap();
        journal.append_batch(&[ops::entry(&a).unwrap()]).unwrap();
        journal.append_batch(&[ops::entry(&a2).unwrap()]).unwrap();
        id
    };
    {
        // ALLOW: without the bad record A is served as succeeded
        let h = host(&d.0, card_facts());
        let admin = login(&h);
        let (s, b) = op_get(&h, Some(&admin), &a_id);
        assert_eq!(s, 200, "{b}");
        assert_eq!(json(&b)["state"], "succeeded", "{b}");
        assert_eq!(op_record_count(&h), 2);
        let p = h.packages.as_ref().unwrap();
        assert!(op::operation_id_of(&[0xff, 0xff]).is_none());
        p.journal
            .lock()
            .unwrap()
            .append_batch(&[(op::RECORD_TYPE, 1, vec![0xff, 0xff])])
            .unwrap();
    }
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    // DENY: start appended nothing
    assert_eq!(op_record_count(&h), 3);
    let (s, b) = op_get(&h, Some(&admin), &a_id);
    assert_eq!(s, 500, "{b}");
    assert_eq!(detail(&b), "ERR_INTERNAL", "{b}");
    assert!(json(&b).get("state").is_none(), "{b}");
    assert!(!b.contains("succeeded") && !b.contains("running"), "{b}");
    let unknown = OperationId::from_bytes([0x33; 16]).unwrap().to_text();
    let (s, b) = op_get(&h, Some(&admin), &unknown);
    assert_eq!((s, detail(&b)), (500, "ERR_INTERNAL".to_owned()), "{b}");
    assert_eq!(op_get(&h, None, &a_id).0, 401);
    let (s, _, b) = ask(&h, request("GET", "/v1/operations", Some(&admin), "", b""));
    assert_eq!(s, 500, "{b}");
    assert_eq!(detail(&b), "ERR_INTERNAL", "{b}");
    let p = h.packages.as_ref().unwrap();
    let other = PrincipalId::from_bytes([0x5b; 16]).unwrap();
    assert!(p.operations(other, false).is_err());
    assert!(matches!(
        p.operation(other, false, &a.operation_id),
        Some(Err(()))
    ));
    // DENY: no mint, and nothing appended through verification
    completes_without_an_operation(&h, &admin, &id);
    assert_eq!(op_record_count(&h), 3);
}

/// S1.6 S6-R18 (S6f review LOW-1). DENY: an upload session whose operation is corrupt (a valid running rev 1, then
/// an undecodable rev 2 whose key 1 still names it) completes after a restart with a 202 that names no operation (no
/// `operation_id`, no `Location`), and no `0x0040` record is added through verification. ALLOW: the corrupt-free
/// path is `upload_complete_creates_one_operation_served_across_a_restart`.
#[test]
fn a_corrupt_linked_upload_completes_without_an_operation() {
    let d = tmp("operations-corrupt-linked");
    let artifact = fixture("valid-signed-fixture.nvx");
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len());
    let id = {
        let h = host(&d.0, card_facts());
        let (_, admin) = tokens(&h);
        let id = received(&h, &admin, "ik_corrupt_linked_0123456789", &body, &artifact);
        let rec = ops::mint(
            &PackageUploadId::parse_text(&id).unwrap(),
            PrincipalId::from_bytes([0x5a; 16]).unwrap(),
            None,
            nv_stx_types::generation::DevelopmentEpoch::new(1).unwrap(),
            NOW_MS,
        )
        .unwrap();
        let (ty, version, payload) = ops::entry(&rec).unwrap();
        let p = h.packages.as_ref().unwrap();
        let mut journal = p.journal.lock().unwrap();
        journal
            .append_batch(&[(ty, version, payload.clone())])
            .unwrap();
        journal.append_batch(&[(ty, 2, payload)]).unwrap();
        id
    };
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    assert_eq!(op_record_count(&h), 2);
    completes_without_an_operation(&h, &admin, &id);
    assert_eq!(op_record_count(&h), 2);
}

#[test]
fn uploads_need_an_unrestricted_node_admin() {
    let d = tmp("authz");
    let h = host(&d.0, card_facts());
    let (restricted, admin) = tokens(&h);
    let artifact = fixture("valid-signed-fixture.nvx");
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len());
    // DENY: no session is the §3.8 401; the claim's restricted host-maintenance session is AUZ_DENIED (XO Q5)
    let (s, _, b) = ask(
        &h,
        request(
            "POST",
            UPLOADS_PATH,
            None,
            "idempotency-key: ik_authz_0123456789\r\n",
            &body,
        ),
    );
    assert_eq!((s, detail(&b)), (401, "AUZ_TOKEN_INVALID".to_owned()));
    let (s, b) = reserve(&h, &restricted, "ik_authz_0123456789", &body);
    assert_eq!((s, detail(&b)), (403, "AUZ_DENIED".to_owned()));
    // ALLOW: the same reservation with the administrator's unrestricted session
    let (s, b) = reserve(&h, &admin, "ik_authz_0123456789", &body);
    assert_eq!(s, 201, "{b}");
    let v = json(&b);
    let id = v["upload_id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("pu_"), "{id}");
    assert_eq!(v["state"], "open");
    assert_eq!(v["max_chunk_bytes"], MAX_CHUNK_BYTES);
    // DENY again on the session itself: the restricted session cannot read it either
    let (s, _, b) = ask(
        &h,
        request(
            "GET",
            &format!("{UPLOADS_PATH}/{id}"),
            Some(&restricted),
            "",
            b"",
        ),
    );
    assert_eq!((s, detail(&b)), (403, "AUZ_DENIED".to_owned()));
    assert_eq!(get(&h, &admin, &id).0, 200);
}

/// The fixture key is trusted only through a fixture-class policy, which only a `bed-probe-root` build honours.
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_signed_artifact_is_verified_and_staged_inert() {
    let d = tmp("signed");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    let artifact = fixture("valid-signed-fixture.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_signed_0123456789",
        &reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len()),
        &artifact,
    );
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(v["verification"]["artifact_digest"], SIGNED_DIGEST);
    assert_eq!(v["verification"]["signature_status"], "verified");
    assert_eq!(v["verification"]["provenance_status"], "verified");
    // the tree is staged under its digest, inert; the upload's bytes are gone
    assert_eq!(staged(&d.0), vec![SIGNED_DIGEST.to_owned()]);
    let tree = d.0.join("packages/staged").join(SIGNED_DIGEST);
    assert!(tree.join("bin/nv-stxctl-fixture").is_file());
    // the verified manifest is kept beside the tree, the bytes the digest hashes (SEAM-19 owner ruling Q1)
    assert_eq!(
        staged_manifests(&d.0),
        vec![format!("{SIGNED_DIGEST}{}", staged_manifest::SUFFIX)]
    );
    let digest = ArtifactDigest::from_str(SIGNED_DIGEST).unwrap();
    let kept = staged_manifest::read(&d.0.join("packages/staged"), &digest).unwrap();
    assert_eq!(nv_stx_package::sha256(&kept), digest.0);
    assert_eq!(
        fs::read_dir(d.0.join("packages/uploads")).unwrap().count(),
        0
    );
}

#[cfg(feature = "bed-probe-root")]
/// Every batch of the journal that holds an audit record: its record types, its `0x0031` record and its decoded
/// audit event.
fn audit_batches(
    store: &Arc<Mutex<Store>>,
) -> Vec<(
    Vec<u16>,
    Option<UploadProgressRecord>,
    nv_stx_telemetry::audit::proto::AuditEvent,
)> {
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    let s = store.lock().unwrap();
    let (mut out, mut batch) = (Vec::new(), Vec::new());
    for f in s.frames() {
        if f.flags & FLAG_BATCH_START != 0 {
            batch.clear();
        }
        batch.push(f.clone());
        if f.flags & FLAG_BATCH_END == 0 {
            continue;
        }
        let types: Vec<u16> = batch.iter().map(|f| f.record_type).collect();
        let progress = batch
            .iter()
            .find(|f| f.record_type == progress::RECORD_TYPE)
            .map(|f| progress::decode(&f.payload, f.payload_version).unwrap());
        for a in batch
            .iter()
            .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        {
            let ev = nv_stx_telemetry::audit::decode(&a.payload).unwrap();
            out.push((types.clone(), progress.clone(), ev.event().clone()));
        }
    }
    out
}

/// ALLOW and DENY (WP-D0-11 residual (1), SEAM-18 OD-TEL-23): an upload session's terminal state is journalled with its
/// J1 `ext.package.*` record in the same batch, the session's owner as the actor and the session as the target:
/// verified (with its `0x8030` record), rejected (the failure code the API shows) and deleted while open. A delete by a
/// session that may not upload (the claim's restricted session) is refused and writes no record.
#[cfg(feature = "bed-probe-root")]
#[test]
fn terminal_states_write_their_audit_record_in_the_same_batch() {
    use nv_stx_telemetry::audit::kinds::{
        EXT_PACKAGE_REJECTED, EXT_PACKAGE_UPLOAD_ABORTED, EXT_PACKAGE_VERIFIED,
    };
    use nv_stx_telemetry::audit::proto::{actor::Actor as A, audit_outcome::Outcome};
    let d = tmp("audit");
    let (h, store) = host_with(&d.0, card_facts(), NOW_MS, BUDGETS);
    let (restricted, admin) = tokens(&h);
    let signed = fixture("valid-signed-fixture.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_audit_signed_0123456",
        &reservation("core", "0.3.0", SIGNED_DIGEST, signed.len()),
        &signed,
    );
    assert_eq!(v["state"], "verified", "{v}");
    let unsigned = fixture("unsigned-production.nvx");
    let r = upload(
        &h,
        &admin,
        "ik_audit_unsigned_01234",
        &reservation("core", "0.3.0", SIGNED_DIGEST, unsigned.len()),
        &unsigned,
    );
    assert_eq!(r["state"], "failed", "{r}");
    let open = reserved(
        &h,
        &admin,
        "ik_audit_open_012345678",
        &reservation("core", "0.3.0", SIGNED_DIGEST, signed.len()),
    );
    let before = audit_batches(&store).len();
    // DENY: the restricted session may not delete it; nothing is audited
    assert_eq!(delete(&h, &restricted, &open), 403);
    assert_eq!(audit_batches(&store).len(), before);
    // ALLOW: its owner deletes it
    assert_eq!(delete(&h, &admin, &open), 204);

    let got: Vec<_> = audit_batches(&store)
        .into_iter()
        .filter(|(_, _, ev)| ev.kind_code >> 16 == 0x0008)
        .collect();
    assert_eq!(got.len(), 3, "one record per terminal state");
    let staged_rec = staged_rec::RECORD_TYPE;
    let audit = crate::journal::store::AUDIT_RECORD;
    // a completed upload's outcome also settles its operation (owner ruling S6-R16): the operation's rev 2
    // (0x0040) is in the same batch as the state and its audit record; an aborted session never completed, so it has
    // no operation and its batch is unchanged
    let operation = nv_stx_mgmt_api::operation::RECORD_TYPE;
    let expect = [
        (
            EXT_PACKAGE_VERIFIED,
            vec![staged_rec, progress::RECORD_TYPE, operation, audit],
            ProgressState::Verified,
            v["upload_id"].clone(),
            None,
        ),
        (
            EXT_PACKAGE_REJECTED,
            vec![progress::RECORD_TYPE, operation, audit],
            ProgressState::Failed,
            r["upload_id"].clone(),
            r["failure"]["code"].as_str(),
        ),
        (
            EXT_PACKAGE_UPLOAD_ABORTED,
            vec![progress::RECORD_TYPE, audit],
            ProgressState::Aborted,
            serde_json::json!(open),
            None,
        ),
    ];
    for ((types, progress, ev), (kind, want_types, state, id, code)) in got.iter().zip(expect) {
        assert_eq!(ev.kind_code, kind);
        assert_eq!(
            types, &want_types,
            "the state and its audit record are one batch"
        );
        let p = progress.as_ref().unwrap();
        assert_eq!(p.state, state);
        assert_eq!(p.upload_id.to_text(), id.as_str().unwrap());
        // the actor is the session's owner, the target the session
        assert!(matches!(&ev.actor.as_ref().unwrap().actor,
            Some(A::Principal(a)) if a.principal_id == p.owner.as_bytes().to_vec() && a.realm == "local"));
        let t = ev.target.as_ref().unwrap();
        assert_eq!(
            (t.resource_kind.as_str(), t.resource_id.clone()),
            ("package_upload", p.upload_id.as_bytes().to_vec())
        );
        match (&ev.outcome.as_ref().unwrap().outcome, code) {
            (Some(Outcome::Failed(f)), Some(c)) => assert_eq!(f.error_code, c),
            (Some(Outcome::Succeeded(_)), None) => {}
            other => panic!("outcome {other:?}"),
        }
    }
}

/// Steps 4 and 1 run only after trust is admitted, so this needs the fixture policy: a `bed-probe-root` build.
#[cfg(feature = "bed-probe-root")]
#[test]
fn refused_artifacts_stage_nothing() {
    let d = tmp("refused");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    // DENY: no release envelope (step 10), a digest other than the reservation's (step 4), a manifest other than the
    // reserved release (step 1)
    let unsigned = fixture("unsigned-production.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_unsigned_012345678",
        &reservation("core", "0.3.0", SIGNED_DIGEST, unsigned.len()),
        &unsigned,
    );
    assert_eq!(
        (
            v["state"].as_str(),
            v["failure"]["code"].as_str(),
            v["failure"]["step"].as_u64()
        ),
        (Some("failed"), Some("DEP_SIGNATURE_REQUIRED"), Some(10)),
        "{v}"
    );
    let signed = fixture("valid-signed-fixture.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_digest_0123456789",
        &reservation("core", "0.3.0", GENERIC_DIGEST, signed.len()),
        &signed,
    );
    assert_eq!(
        (v["failure"]["code"].as_str(), v["failure"]["step"].as_u64()),
        (Some("DEP_ARTIFACT_DIGEST_MISMATCH"), Some(4)),
        "{v}"
    );
    let v = upload(
        &h,
        &admin,
        "ik_unbound_012345678",
        &reservation("core", "9.9.9", SIGNED_DIGEST, signed.len()),
        &signed,
    );
    assert_eq!(
        (v["failure"]["code"].as_str(), v["failure"]["step"].as_u64()),
        (Some("DEP_UPLOAD_UNBOUND"), Some(1)),
        "{v}"
    );
    let v = upload(
        &h,
        &admin,
        "ik_kind_01234567890",
        &reservation("plugin", "0.3.0", SIGNED_DIGEST, signed.len()),
        &signed,
    );
    assert_eq!(v["failure"]["code"], "DEP_UPLOAD_UNBOUND", "{v}");
    assert!(staged(&d.0).is_empty(), "{:?}", staged(&d.0));
    assert!(
        staged_manifests(&d.0).is_empty(),
        "a refused artifact keeps no manifest"
    );
    // ALLOW: the same signed bytes under the right reservation are staged
    let v = upload(
        &h,
        &admin,
        "ik_right_0123456789",
        &reservation("core", "0.3.0", SIGNED_DIGEST, signed.len()),
        &signed,
    );
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(staged(&d.0), vec![SIGNED_DIGEST.to_owned()]);
}

/// SEAM-19 INV-DEP-52 (review HIGH): no card accepts a fixture policy. DENY: a default (release-shaped) build given
/// `policy-fixture.json` drops it, so the fixture-signed artifact is refused at step 10 `DEP_SIGNATURE_REQUIRED` and
/// nothing is staged; ALLOW: a `bed-probe-root` build honours it from its state root and stages the artifact. A
/// tampered release statement is refused at step 10 in both builds.
#[test]
fn a_fixture_policy_is_honoured_only_in_a_bed_build() {
    let d = tmp("fixture-policy");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    let signed = fixture("valid-signed-fixture.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_fixture_policy_01",
        &reservation("core", "0.3.0", SIGNED_DIGEST, signed.len()),
        &signed,
    );
    if cfg!(feature = "bed-probe-root") {
        assert_eq!(v["state"], "verified", "{v}");
        assert_eq!(staged(&d.0), vec![SIGNED_DIGEST.to_owned()]);
    } else {
        assert_eq!(
            (
                v["state"].as_str(),
                v["failure"]["code"].as_str(),
                v["failure"]["step"].as_u64()
            ),
            (Some("failed"), Some("DEP_SIGNATURE_REQUIRED"), Some(10)),
            "{v}"
        );
        assert!(staged(&d.0).is_empty(), "{:?}", staged(&d.0));
    }
    let tampered = fixture("tampered-release-statement.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_fixture_tampered1",
        &reservation("core", "0.3.0", SIGNED_DIGEST, tampered.len()),
        &tampered,
    );
    let want = if cfg!(feature = "bed-probe-root") {
        "DEP_SIGNER_NOT_TRUSTED"
    } else {
        "DEP_SIGNATURE_REQUIRED"
    };
    assert_eq!(
        (
            v["state"].as_str(),
            v["failure"]["code"].as_str(),
            v["failure"]["step"].as_u64()
        ),
        (Some("failed"), Some(want), Some(10)),
        "{v}"
    );
    // the tampered bytes staged nothing (the signed artifact's tree is the only entry in a bed build)
    let n = usize::from(cfg!(feature = "bed-probe-root"));
    assert_eq!(staged(&d.0).len(), n, "{:?}", staged(&d.0));
}

/// Operator ruling q78: an older peer's reservation of the retired `debug-tool` kind is 501 `ERR_UNSUPPORTED` (never
/// the malformed-message answer), opens no session and binds no idempotency key; ALLOW: the same key then reserves a
/// `core` upload.
#[test]
fn a_retired_debug_tool_reservation_is_unsupported() {
    let d = tmp("retired");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    let dbg = reservation("debug-tool", "0.3.0", SIGNED_DIGEST, 10);
    let (s, b) = reserve(&h, &admin, "ik_retired_0123456789", &dbg);
    assert_eq!((s, detail(&b)), (501, "ERR_UNSUPPORTED".to_owned()), "{b}");
    // a kind that never existed stays the malformed-message answer
    let unknown = reservation("firmware", "0.3.0", SIGNED_DIGEST, 10);
    assert_eq!(
        detail(&reserve(&h, &admin, "ik_unknown_0123456789", &unknown).1),
        "ERR_MALFORMED_MESSAGE"
    );
    let core = reservation("core", "0.3.0", SIGNED_DIGEST, 10);
    let (s, b) = reserve(&h, &admin, "ik_retired_0123456789", &core);
    assert_eq!(s, 201, "{b}");
}

#[test]
fn chunks_are_bounded_checked_and_idempotent() {
    let d = tmp("chunks");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    let artifact = fixture("valid-signed-fixture.nvx");
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len());
    let (s, b) = reserve(&h, &admin, "ik_chunks_0123456789", &body);
    assert_eq!(s, 201, "{b}");
    let id = json(&b)["upload_id"].as_str().unwrap().to_owned();
    // the same key and body replay the session; another body under that key is a conflict
    let (s, b) = reserve(&h, &admin, "ik_chunks_0123456789", &body);
    assert_eq!(
        (s, json(&b)["upload_id"].as_str()),
        (201, Some(id.as_str()))
    );
    let other = reservation("core", "0.3.1", SIGNED_DIGEST, artifact.len());
    assert_eq!(
        detail(&reserve(&h, &admin, "ik_chunks_0123456789", &other).1),
        "ERR_IDEMPOTENCY_KEY_REUSED"
    );
    // a missing key is refused
    let (s, _, b) = ask(&h, request("POST", UPLOADS_PATH, Some(&admin), "", &body));
    assert_eq!(
        (s, detail(&b)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    // a wrong chunk digest records nothing
    let (s, b) = put(&h, &admin, &id, 0, &artifact[..100], Some("00".repeat(32)));
    assert_eq!((s, detail(&b)), (422, "MGT_FIELD_INVALID".to_owned()));
    assert_eq!(
        json(&get(&h, &admin, &id).1)["received"],
        serde_json::json!([])
    );
    // a chunk past total_size, a non-canonical offset
    let len = artifact.len();
    assert_eq!(
        put(&h, &admin, &id, len - 10, &artifact[..100], None).0,
        422
    );
    let (s, _, _) = ask(
        &h,
        request(
            "PUT",
            &format!("{UPLOADS_PATH}/{id}/chunks/007"),
            Some(&admin),
            &format!("{CHUNK_SHA256_HEADER}: {}\r\n", hex(&sha256(b"x"))),
            b"x",
        ),
    );
    assert_eq!(s, 422);
    // ALLOW: a chunk, then the same bytes again (200, idempotent); DENY: different bytes over them (409)
    assert_eq!(put(&h, &admin, &id, 0, &artifact[..200], None).0, 200);
    assert_eq!(put(&h, &admin, &id, 100, &artifact[100..200], None).0, 200);
    let mut changed = artifact[100..200].to_vec();
    changed[0] ^= 1;
    let (s, b) = put(&h, &admin, &id, 100, &changed, None);
    assert_eq!(
        (s, detail(&b)),
        (409, "MGT_UPLOAD_RANGE_CONFLICT".to_owned())
    );
    // complete needs every byte
    let (s, b) = complete(&h, &admin, &id);
    assert_eq!(
        (s, detail(&b)),
        (409, "MGT_UPLOAD_RANGE_CONFLICT".to_owned())
    );
    assert!(staged(&d.0).is_empty());
    // an oversized chunk is refused before its body is read
    let big = vec![0u8; MAX_CHUNK_LEN + 1];
    assert_eq!(put(&h, &admin, &id, 0, &big, None).0, 413);
    // abort reclaims the session; it is then the concealed 404
    let (s, _, _) = ask(
        &h,
        request(
            "DELETE",
            &format!("{UPLOADS_PATH}/{id}"),
            Some(&admin),
            "",
            b"",
        ),
    );
    assert_eq!(s, 204);
    let (s, b) = get(&h, &admin, &id);
    assert_eq!((s, detail(&b)), (404, "not_found".to_owned()));
    assert_eq!(
        fs::read_dir(d.0.join("packages/uploads")).unwrap().count(),
        0
    );
}

/// [`host`] whose packages store is opened as `open_for_node` opens it, with node.toml's `staging_budget_bytes` set to
/// `configured` (it enforces [`effective_staging_budget`] of it).
fn budget_host(d: &Path, configured: u64) -> Arc<ClaimHost> {
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled_with(&d.join("journal"), *node().as_bytes(), BUDGETS).unwrap(),
    ));
    let trust = d.join("trust");
    fs::create_dir_all(&trust).unwrap();
    fs::write(trust.join("policy.json"), fixture("policy-fixture.json")).unwrap();
    let packages = d.join("packages");
    fs::create_dir_all(&packages).unwrap();
    let p = PackageHost::open_with_budget(
        &packages,
        trust.join("policy.json"),
        card_facts(),
        NOW_MS,
        Arc::clone(&j),
        NonZeroU64::new(configured).unwrap(),
    )
    .unwrap();
    let h = ClaimHost::open(j, node(), 1_762_400_000_000).unwrap().0;
    Arc::new(h.with_packages(Some(Arc::new(p))))
}

/// Every journal frame (any record type).
fn frame_count(h: &Arc<ClaimHost>) -> usize {
    let p = h.packages.as_ref().unwrap();
    let j = p.journal.lock().unwrap();
    j.frames().len()
}

const MIB: u64 = 1024 * 1024;

/// XO ruling on #1279 (a): node.toml's staging budget is enforced at upload create. DENY: with the budget lowered to
/// 1 MiB, a reservation of 1 MiB + 1 is 413 `ERR_LIMIT_EXCEEDED`, and nothing is reserved, journalled or created on
/// disk; a second session that would take the open sessions' reserved bytes past the budget is refused too, with
/// nothing journalled; a real artifact over a budget one byte below its size is refused at create. ALLOW: exactly
/// 1 MiB is reserved (201). The sink half is `a_signed_artifact_stages_under_a_lowered_staging_budget`.
#[test]
fn an_upload_over_a_lowered_staging_budget_is_refused() {
    let d = tmp("budget-deny");
    let h = budget_host(&d.0, MIB);
    let (_, admin) = tokens(&h);
    let frames = frame_count(&h);
    // DENY: one byte over the budget
    let over = reservation("core", "0.3.0", SIGNED_DIGEST, (MIB + 1) as usize);
    let (s, b) = reserve(&h, &admin, "ik_over_0123456789ab", &over);
    assert_eq!((s, detail(&b)), (413, "ERR_LIMIT_EXCEEDED".to_owned()));
    assert_eq!(frame_count(&h), frames, "a refused create journals nothing");
    assert_eq!(
        upload_dirs(&d.0).len(),
        0,
        "a refused create reserves nothing"
    );
    // ALLOW: exactly the budget
    let at = reservation("core", "0.3.0", SIGNED_DIGEST, MIB as usize);
    let (s, b) = reserve(&h, &admin, "ik_at_0123456789abcd", &at);
    assert_eq!(s, 201, "{b}");
    assert_eq!(upload_dirs(&d.0).len(), 1);
    // DENY: the open sessions' reserved bytes together stay within the same budget (transient: the room is held now)
    let frames = frame_count(&h);
    let more = reservation("core", "0.3.1", SIGNED_DIGEST, 1);
    let (s, b) = reserve(&h, &admin, "ik_more_0123456789ab", &more);
    assert_eq!(detail(&b), "ERR_RESERVE_EXHAUSTED", "{s} {b}");
    assert_eq!(json(&b)["params"]["budget"], "staging_bytes", "{b}");
    assert_eq!(frame_count(&h), frames);
    assert_eq!(upload_dirs(&d.0).len(), 1);

    // DENY: a real artifact's size over a budget one byte below it is refused at create
    let artifact = fixture("valid-signed-fixture.nvx");
    let d = tmp("budget-tight");
    let h = budget_host(&d.0, artifact.len() as u64 - 1);
    let (_, admin) = tokens(&h);
    let (s, b) = reserve(
        &h,
        &admin,
        "ik_tight_0123456789a",
        &reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len()),
    );
    assert_eq!((s, detail(&b)), (413, "ERR_LIMIT_EXCEEDED".to_owned()));
}

/// XO ruling on #1279 (a), the sink half: under a lowered 1 MiB staging budget a signed artifact uploads, verifies and
/// stages, so DirSink holds the same budget create enforces. The fixture key is trusted only through a fixture-class
/// policy, which only a `bed-probe-root` build honours (as `a_signed_artifact_is_verified_and_staged_inert`).
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_signed_artifact_stages_under_a_lowered_staging_budget() {
    let d = tmp("budget-allow");
    let h = budget_host(&d.0, MIB);
    let (_, admin) = tokens(&h);
    let artifact = fixture("valid-signed-fixture.nvx");
    assert!((artifact.len() as u64) < MIB);
    let v = upload(
        &h,
        &admin,
        "ik_budget_0123456789",
        &reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len()),
        &artifact,
    );
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(staged(&d.0), vec![SIGNED_DIGEST.to_owned()]);
}

/// The reservation SUM under a lowered staging budget (1 MiB), both halves. ALLOW: two open sessions of 512 KiB each
/// bring the reserved bytes EXACTLY to the budget and both are created (201). DENY: a third create of one byte would
/// take the sum past the budget and is refused with the transient `ERR_RESERVE_EXHAUSTED`, journalling and creating
/// nothing.
#[test]
fn the_reservation_sum_may_reach_the_staging_budget_exactly() {
    let d = tmp("budget-sum");
    let h = budget_host(&d.0, MIB);
    let (_, admin) = tokens(&h);
    let half = (MIB / 2) as usize;
    // ALLOW: 512 KiB + 512 KiB = the budget
    let first = reservation("core", "0.3.0", SIGNED_DIGEST, half);
    let (s, b) = reserve(&h, &admin, "ik_sum_a_0123456789a", &first);
    assert_eq!(s, 201, "{b}");
    let second = reservation("core", "0.3.1", GENERIC_DIGEST, half);
    let (s, b) = reserve(&h, &admin, "ik_sum_b_0123456789a", &second);
    assert_eq!(s, 201, "the sum may reach the budget exactly: {b}");
    assert_eq!(upload_dirs(&d.0).len(), 2);
    // DENY: one byte more over the full sum. The open sessions hold the room now, so the aggregate bound is the
    // transient (`after_change`) ERR_RESERVE_EXHAUSTED at its registry status, never the permanent ERR_LIMIT_EXCEEDED
    // a single over-budget reservation gets (413). SEAM-17 owner ruling (nv-stx3, 8 Nov 2026, revising the same day's
    // 400 ERR_LIMIT_EXCEEDED): the E2 executor waits and retries on it instead of failing the device
    let frames = frame_count(&h);
    let more = reservation("core", "0.3.2", SIGNED_DIGEST, 1);
    let (s, b) = reserve(&h, &admin, "ik_sum_c_0123456789a", &more);
    assert_eq!(detail(&b), "ERR_RESERVE_EXHAUSTED", "{s} {b}");
    // DoD-2 EX-D0-04: the refusal names the exhausted budget, the staging bytes, not the session bound
    assert_eq!(json(&b)["params"]["budget"], "staging_bytes", "{b}");
    assert!(!(200..300).contains(&s) && s != 413, "{s} {b}");
    assert_eq!(frame_count(&h), frames, "a refused create journals nothing");
    assert_eq!(upload_dirs(&d.0).len(), 2);
}

/// #1405 review MED-1 (XO): settled sessions give their `MAX_SESSIONS` slots back. ALLOW: with the bound filled by
/// settled (failed) sessions and open ones, a new create succeeds, and only the settled sessions are forgotten. DENY:
/// with the bound filled by open sessions only, a create is the transient ERR_RESERVE_EXHAUSTED and every open
/// session stays.
#[test]
fn settled_sessions_give_their_slots_back_at_the_session_bound() {
    let d = tmp("settled-slots");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    // two settled sessions: a verification that fails (no release envelope, step 10)
    let unsigned = fixture("unsigned-production.nvx");
    let mut failed = Vec::new();
    for i in 0..2 {
        let v = upload(
            &h,
            &admin,
            &format!("ik_fail_{i:02}_0123456789"),
            &reservation("core", &format!("0.4.{i}"), SIGNED_DIGEST, unsigned.len()),
            &unsigned,
        );
        assert_eq!(v["state"], "failed", "{v}");
        failed.push(v["upload_id"].as_str().unwrap().to_owned());
    }
    // fill the rest of the bound with open sessions
    let mut open = Vec::new();
    for i in 0..(super::MAX_SESSIONS - 2) {
        let (s, b) = reserve(
            &h,
            &admin,
            &format!("ik_open_{i:02}_0123456789"),
            &reservation("core", &format!("0.5.{i}"), SIGNED_DIGEST, 16),
        );
        assert_eq!(s, 201, "{b}");
        open.push(json(&b)["upload_id"].as_str().unwrap().to_owned());
    }
    // ALLOW: the bound is full, but two of its sessions are settled: the create succeeds
    let (s, b) = reserve(
        &h,
        &admin,
        "ik_after_settled_0123",
        &reservation("core", "0.6.0", SIGNED_DIGEST, 16),
    );
    assert_eq!(s, 201, "a settled session's slot comes back: {b}");
    open.push(json(&b)["upload_id"].as_str().unwrap().to_owned());
    for id in &failed {
        assert_eq!(
            get(&h, &admin, id).0,
            404,
            "the settled session {id} is forgotten"
        );
    }
    for id in &open {
        assert_eq!(get(&h, &admin, id).0, 200, "the open session {id} stays");
    }
    // DENY: now 31 open sessions and one free slot; fill it, then the bound holds only open sessions
    let (s, b) = reserve(
        &h,
        &admin,
        "ik_last_slot_01234567",
        &reservation("core", "0.6.1", SIGNED_DIGEST, 16),
    );
    assert_eq!(s, 201, "{b}");
    open.push(json(&b)["upload_id"].as_str().unwrap().to_owned());
    let frames = frame_count(&h);
    let (s, b) = reserve(
        &h,
        &admin,
        "ik_over_open_01234567",
        &reservation("core", "0.6.2", SIGNED_DIGEST, 16),
    );
    assert_eq!(detail(&b), "ERR_RESERVE_EXHAUSTED", "{s} {b}");
    // DoD-2 EX-D0-04: the refusal names the exhausted budget, the session bound (16 bytes each fit the staging budget)
    assert_eq!(json(&b)["params"]["budget"], "sessions", "{b}");
    assert_eq!(frame_count(&h), frames, "a refused create journals nothing");
    for id in &open {
        assert_eq!(
            get(&h, &admin, id).0,
            200,
            "an open session is never forgotten: {id}"
        );
    }
}

/// XO ruling on #1279 (a): the packages store enforces `min(node.toml, MAX_TOTAL_SIZE)`, the value
/// [`effective_staging_budget`] gives, so a configured value above 2 GiB enforces 2 GiB; the resource-policy view
/// reports this value under `enforced.staging_budget_bytes`. DENY: on a store configured with 4 GiB, a reservation of
/// 2 GiB + 1 is 413; ALLOW: 2 GiB is reserved.
#[test]
fn the_staging_budget_enforced_is_min_of_configured_and_two_gib() {
    let two_gib = MAX_TOTAL_SIZE;
    assert_eq!(two_gib, 2_147_483_648);
    for (configured, want) in [
        (MIB, MIB),
        (two_gib - 1, two_gib - 1),
        (two_gib, two_gib),
        (two_gib + 1, two_gib),
        (4 * 1024 * MIB, two_gib),
        (u64::MAX, two_gib),
    ] {
        let d = tmp("budget-view");
        let h = budget_host(&d.0, configured);
        let enforced = h.packages.as_ref().unwrap().staging_budget.get();
        assert_eq!(enforced, want, "{configured}");
        assert_eq!(
            effective_staging_budget(NonZeroU64::new(configured).unwrap()).get(),
            want,
            "{configured}"
        );
    }
    // behaviourally: a 4 GiB node.toml value enforces 2 GiB at create
    let d = tmp("budget-4g");
    let h = budget_host(&d.0, 4 * 1024 * MIB);
    let (_, admin) = tokens(&h);
    let over = reservation("core", "0.3.0", SIGNED_DIGEST, (two_gib + 1) as usize);
    let (s, b) = reserve(&h, &admin, "ik_4g_over_012345678", &over);
    assert_eq!((s, detail(&b)), (413, "ERR_LIMIT_EXCEEDED".to_owned()));
    assert_eq!(upload_dirs(&d.0).len(), 0);
    let at = reservation("core", "0.3.0", SIGNED_DIGEST, two_gib as usize);
    let (s, b) = reserve(&h, &admin, "ik_4g_at_0123456789a", &at);
    assert_eq!(s, 201, "{b}");
}

#[test]
fn the_staging_sink_bounds_what_an_unverified_manifest_declares() {
    // review H1: files reach the sink before the signature is checked, so the sink bounds them itself
    let d = tmp("sink");
    let mut s = DirSink::new(d.0.clone(), 100, 0);
    // ALLOW: files within the budget, each receiving exactly its declared size
    s.begin_file("bin/a", 60).unwrap();
    s.write(&[1u8; 60]).unwrap();
    // DENY: one byte more than declared
    assert_eq!(
        s.write(&[1u8]).unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
    s.end_file().unwrap();
    s.begin_file("share/b", 40).unwrap();
    s.write(&[2u8; 40]).unwrap();
    s.end_file().unwrap();
    assert_eq!(fs::read(d.0.join("bin/a")).unwrap().len(), 60);
    // DENY: a declared size past the budget, before anything is written; paths outside the directory
    let e = s.begin_file("share/c", 1).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::StorageFull);
    assert!(!d.0.join("share/c").exists());
    let mut s = DirSink::new(d.0.clone(), u64::MAX, 0);
    for bad in ["../x", "/etc/x", "a//b", "./a", ""] {
        assert_eq!(
            s.begin_file(bad, 1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "{bad}"
        );
    }
    // DENY: a file that would leave the filesystem below the floor (here, more than any disk holds)
    let mut s = DirSink::new(d.0.clone(), u64::MAX, u64::MAX / 2);
    assert_eq!(
        s.begin_file("big", 1).unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
    assert!(!d.0.join("big").exists());
}

/// XO order "enforce ... in DirSink, with a deny test", DirSink alone at a 1 KiB budget. ALLOW: files declaring 1024
/// bytes together are staged whole. DENY: one more declared byte is refused with the budget error before its file is
/// created, and a fresh sink refuses a single file declaring 1025 bytes the same way; neither file is left in place.
#[test]
fn the_staging_sink_refuses_one_byte_past_its_budget() {
    let budget_error = |e: io::Error| (e.kind(), e.to_string());
    let refused = (
        io::ErrorKind::StorageFull,
        "the staging budget is exhausted".to_owned(),
    );
    let d = tmp("sink-1k");
    let mut s = DirSink::new(d.0.clone(), 1024, 0);
    // ALLOW: 1000 + 24 = the budget
    s.begin_file("bin/a", 1000).unwrap();
    s.write(&[1u8; 1000]).unwrap();
    s.end_file().unwrap();
    s.begin_file("share/b", 24).unwrap();
    s.write(&[2u8; 24]).unwrap();
    s.end_file().unwrap();
    assert_eq!(fs::read(d.0.join("bin/a")).unwrap().len(), 1000);
    assert_eq!(fs::read(d.0.join("share/b")).unwrap().len(), 24);
    // DENY: one byte past the budget
    assert_eq!(
        budget_error(s.begin_file("share/c", 1).unwrap_err()),
        refused
    );
    assert!(!d.0.join("share/c").exists());
    // DENY: one file of the budget plus one byte
    let d = tmp("sink-1k-one");
    let mut s = DirSink::new(d.0.clone(), 1024, 0);
    assert_eq!(
        budget_error(s.begin_file("bin/big", 1025).unwrap_err()),
        refused
    );
    assert!(!d.0.join("bin/big").exists());
}

/// The declared unpacked sizes of `valid-signed-fixture.nvx`'s files (90 + 1520 + 61 + 46), what DirSink counts
/// against the budget; its manifest `total_size_bytes` is the stored total, 1685 (step 2 holds it to that).
const SIGNED_UNPACKED: u64 = 1717;

/// [`PackageHost::verify_and_stage`] of the signed fixture, placed as an upload's artifact, under staging budget
/// `budget`.
fn stage_signed_under(d: &Path, budget: u64) -> Result<Staged, UploadFailure> {
    let h = budget_host(d, budget);
    let p = h.packages.as_ref().unwrap();
    let id = "up_budget_stage";
    let dir = p.dir_of(id);
    fs::create_dir_all(&dir).unwrap();
    let artifact = fixture("valid-signed-fixture.nvx");
    fs::write(dir.join(ARTIFACT_FILE), &artifact).unwrap();
    let r: UploadReservation =
        serde_json::from_slice(&reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len()))
            .unwrap();
    p.verify_and_stage(id, &r)
}

/// XO order "enforce ... in DirSink, with a deny test", through [`PackageHost::verify_and_stage`]: the sink the host
/// builds holds the host's staging budget. DENY: under a budget one byte below the fixture's declared unpacked bytes,
/// the verification is refused by DirSink's budget before the verifier evaluates the manifest (no step, so neither a
/// signature code nor step 8's `DEP_PRESET_UNFIT`), and nothing is left under `staged/`, not even the `.tmp-` tree.
/// CONTROL: under exactly those bytes the budget no longer refuses: a default build fails later, at the signature
/// (the fixture key is not honoured), and a `bed-probe-root` build stages the artifact.
#[test]
fn verify_and_stage_refuses_unpacked_bytes_over_the_staging_budget() {
    let d = tmp("budget-stage-deny");
    match stage_signed_under(&d.0, SIGNED_UNPACKED - 1) {
        Ok(_) => panic!("staged over the staging budget"),
        Err(f) => {
            assert_eq!(f.code, name(err::ERR_INTERNAL), "{}", f.detail);
            assert!(
                f.detail.contains("the staging budget is exhausted"),
                "{}",
                f.detail
            );
            assert!(f.step.is_none(), "{}", f.detail);
        }
    }
    assert!(staged(&d.0).is_empty(), "{:?}", staged(&d.0));
    // CONTROL: the same artifact under exactly its unpacked bytes gets past the budget
    let d = tmp("budget-stage-allow");
    match stage_signed_under(&d.0, SIGNED_UNPACKED) {
        Ok(_) if cfg!(feature = "bed-probe-root") => {
            assert_eq!(staged(&d.0), vec![SIGNED_DIGEST.to_owned()]);
        }
        Ok(_) => panic!("staged in a default build: only a bed build trusts the fixture key"),
        Err(f) => {
            assert!(!f.detail.contains("staging budget"), "{}", f.detail);
            assert_eq!(f.code, "DEP_SIGNATURE_REQUIRED", "{}", f.detail);
            assert!(staged(&d.0).is_empty());
        }
    }
}

#[test]
fn step_6_admits_the_binary_abi_and_refuses_another() {
    // generic-x86-64-valid declares abi.mgmt_api 1.0. ALLOW: the agent's own ABI set (MGMT_API_ABI) passes step 6,
    // so in production it is refused only later, at step 10 (no release signature); DENY: a node implementing only
    // mgmt_api 2.0 refuses it at step 6
    assert_eq!(verify_generic(&generic_facts(), dev()), None);
    assert_eq!(
        verify_generic(&generic_facts(), AdmissionMode::Production),
        Some(("DEP_SIGNATURE_REQUIRED", 10))
    );
    let mut other = generic_facts();
    other.installed_abis = [("mgmt_api".to_owned(), vec!["2.0".to_owned()])]
        .into_iter()
        .collect();
    assert_eq!(
        verify_generic(&other, dev()),
        Some(("DEP_ABI_INCOMPATIBLE", 6))
    );
}

#[test]
fn step_5_checks_the_probed_cpu_features() {
    // generic-x86-64-valid requires sse4.2. ALLOW: the features the probe normalises from b1's recorded cpuinfo
    // (`sse4_2` → `sse4.2`) pass step 5, so in production it is refused only later, at step 10; DENY: the same
    // cpuinfo without `sse4_2` refuses it at step 5 DEP_TARGET_MISMATCH
    let b1 = include_str!("../../../tests/data/cpuinfo-b1-c7i-2cpu.txt");
    let probed = |cpuinfo: &str| PlatformFacts {
        cpu_features: normalise_cpu_features(cpuinfo, CpuArch::X86_64),
        ..generic_facts()
    };
    assert_eq!(verify_generic(&probed(b1), dev()), None);
    assert_eq!(
        verify_generic(&probed(b1), AdmissionMode::Production),
        Some(("DEP_SIGNATURE_REQUIRED", 10))
    );
    let without = b1.replace(" sse4_2 ", " ");
    assert_ne!(without, b1);
    let facts = probed(&without);
    assert!(facts.cpu_features.iter().any(|f| f == "avx2"));
    assert!(!facts.cpu_features.iter().any(|f| f == "sse4.2"));
    assert_eq!(
        verify_generic(&facts, dev()),
        Some(("DEP_TARGET_MISMATCH", 5))
    );
}

fn dev() -> AdmissionMode {
    AdmissionMode::Development {
        epoch: std::num::NonZeroU64::new(1).unwrap(),
    }
}

/// generic-x86-64-valid through `verify_stream` on `facts` under the fixture trust policy: `None` if accepted, else
/// the refusal's code and step.
fn verify_generic(facts: &PlatformFacts, mode: AdmissionMode) -> Option<(&'static str, u8)> {
    let artifact = fixture("generic-x86-64-valid.nvx");
    let trust = TrustPolicy::from_json(&fixture("policy-fixture.json")).unwrap();
    let p = VerificationPolicy {
        mode,
        trust: Some(&trust),
        platform: facts,
        // step 6 against `facts`' own inventory, so a test can vary the node's ABIs (the installation basis)
        abi_basis: AbiBasis::InstalledHost,
        staging_budget_bytes: MAX_TOTAL_SIZE,
        expected_digest: Some(GENERIC_DIGEST.parse().unwrap()),
        now_unix_s: Some(NOW_MS / 1000),
        // a core artifact: step 8's extension checks (and so the ceilings) never run for it; node scope as in production
        install_authority: nv_stx_package::InstallAuthority::Node,
        ceilings: None,
    };
    match verify_stream(
        artifact.as_slice(),
        &p,
        &mut nv_stx_package::verify::DiscardSink,
    ) {
        Ok(_) => None,
        Err(e) => {
            let r = e.rejection().unwrap();
            Some((r.code.as_str(), r.step()))
        }
    }
}

/// The administrator's unrestricted login token (after a restart: the account is journalled, sessions are not).
fn login(h: &Arc<ClaimHost>) -> String {
    let body = format!(r#"{{"mechanism":"local","username":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, _, b) = ask(h, req.into_bytes());
    assert_eq!(status, 201, "{b}");
    json(&b)["access_token"].as_str().unwrap().to_owned()
}

/// The upload directories on disk.
fn upload_dirs(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(d.join("packages/uploads"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// Reserves `body` under `key` and returns the session's ID.
fn reserved(h: &Arc<ClaimHost>, token: &str, key: &str, body: &[u8]) -> String {
    let (s, b) = reserve(h, token, key, body);
    assert_eq!(s, 201, "{b}");
    json(&b)["upload_id"].as_str().unwrap().to_owned()
}

/// S1.7 PR-2a, through the agent API: a restart mid-upload keeps the `pu_` session, its received ranges and its
/// idempotency key; the rest of the artifact completes it and the verifier runs over every resumed byte. In a
/// `bed-probe-root` build (fixture trust honoured) it is verified and staged; in a default build the fixture policy is
/// dropped (INV-DEP-52), so it fails at step 10, past the step-4 digest check of the whole artifact.
#[test]
fn an_upload_resumes_after_a_restart() {
    let d = tmp("resume");
    let signed = fixture("valid-signed-fixture.nvx");
    let half = signed.len() / 2;
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, signed.len());
    let (id, stale) = {
        let h = host(&d.0, card_facts());
        let (_, admin) = tokens(&h);
        let id = reserved(&h, &admin, "ik_resume_0123456789", &body);
        let (s, b) = put(&h, &admin, &id, 0, &signed[..half], None);
        assert_eq!(s, 200, "{b}");
        (id, admin)
    };
    // the restart: every Arc of the claim host, the packages store and the journal is gone; both reopen over the
    // same journal and packages directory
    let h = host(&d.0, card_facts());
    // DENY: the earlier process's session token is gone with it (sessions are in memory)
    assert_eq!(get(&h, &stale, &id).0, 401);
    let admin = login(&h);
    let (s, b) = get(&h, &admin, &id);
    assert_eq!(s, 200, "{b}");
    let v = json(&b);
    assert_eq!(
        (v["upload_id"].as_str(), v["state"].as_str()),
        (Some(id.as_str()), Some("open")),
        "{v}"
    );
    assert_eq!(
        v["received"],
        serde_json::json!([{"start": 0, "end": half}])
    );
    assert_eq!(v["reservation"]["expected_digest"], SIGNED_DIGEST);
    assert_eq!(v["reservation"]["total_size"], signed.len());
    // the reservation replayed under its key is the same session; another body under it is still a conflict
    let (s, b) = reserve(&h, &admin, "ik_resume_0123456789", &body);
    assert_eq!(
        (s, json(&b)["upload_id"].as_str()),
        (201, Some(id.as_str()))
    );
    let other = reservation("core", "0.3.1", SIGNED_DIGEST, signed.len());
    assert_eq!(
        detail(&reserve(&h, &admin, "ik_resume_0123456789", &other).1),
        "ERR_IDEMPOTENCY_KEY_REUSED"
    );
    // the resumed bytes are still checked: different bytes over them are a conflict, the same bytes are not
    let mut changed = signed[..16].to_vec();
    changed[0] ^= 1;
    assert_eq!(
        detail(&put(&h, &admin, &id, 0, &changed, None).1),
        "MGT_UPLOAD_RANGE_CONFLICT"
    );
    assert_eq!(put(&h, &admin, &id, 0, &signed[..16], None).0, 200);
    let (s, b) = put(&h, &admin, &id, half, &signed[half..], None);
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        json(&b)["received"],
        serde_json::json!([{"start": 0, "end": signed.len()}])
    );
    let (s, b) = complete(&h, &admin, &id);
    assert_eq!(s, 202, "{b}");
    let v = settled(&h, &admin, &id);
    if cfg!(feature = "bed-probe-root") {
        assert_eq!(v["state"], "verified", "{v}");
        assert_eq!(v["verification"]["artifact_digest"], SIGNED_DIGEST);
        assert_eq!(staged(&d.0), vec![SIGNED_DIGEST.to_owned()]);
    } else {
        assert_eq!(
            (
                v["state"].as_str(),
                v["failure"]["code"].as_str(),
                v["failure"]["step"].as_u64()
            ),
            (Some("failed"), Some("DEP_SIGNATURE_REQUIRED"), Some(10)),
            "{v}"
        );
        assert!(staged(&d.0).is_empty(), "{:?}", staged(&d.0));
    }
    // after a second restart a failed session is gone; a verified one is restored verified from its 0x8030 record
    // (S1.7 PR-2b). Either way its upload bytes are gone
    drop(h);
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    if cfg!(feature = "bed-probe-root") {
        let (s, b) = get(&h, &admin, &id);
        assert_eq!(
            (s, json(&b)["state"].as_str()),
            (200, Some("verified")),
            "{b}"
        );
    } else {
        assert_eq!(detail(&get(&h, &admin, &id).1), "not_found");
    }
    assert!(upload_dirs(&d.0).is_empty(), "{:?}", upload_dirs(&d.0));
}

/// SEAM-17 R42 (nv-stx3, 18 November 2026; INV-MGT-07, §3.14.2 "durable resume after restart"): a chunk answered 200
/// survives a kill. The EX-D0-04 x86 record of 14 November (`upload-after-kill.json.raw`) had two chunks answered 200,
/// then kill -9, then the session `open` with `received: []`: chunk progress was journalled only once per 64 MiB of
/// newly covered bytes. Through the agent API with the production host: three chunks each answered 200, every `Arc` of
/// the host, its packages store and the journal dropped with no shutdown path (the kill), then a reopen over the same
/// journal and directory. ALLOW: `received` lists every acknowledged byte; an identical re-send is still 200
/// (idempotent) and the rest completes the artifact. DENY: different bytes over an acknowledged range are still 409.
#[test]
fn an_acknowledged_chunk_survives_a_kill() {
    let d = tmp("ack-kill");
    let signed = fixture("valid-signed-fixture.nvx");
    let q = signed.len() / 4;
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, signed.len());
    let prod = |d: &Path| host(d, card_facts());
    let id = {
        let h = prod(&d.0);
        let (_, admin) = tokens(&h);
        let id = reserved(&h, &admin, "ik_ack_kill_01234567", &body);
        for i in 0..3 {
            let (s, b) = put(&h, &admin, &id, i * q, &signed[i * q..(i + 1) * q], None);
            assert_eq!(s, 200, "{b}");
        }
        id
    };
    let h = prod(&d.0);
    let admin = login(&h);
    let (s, b) = get(&h, &admin, &id);
    assert_eq!(s, 200, "{b}");
    let v = json(&b);
    assert_eq!(v["state"], "open", "{v}");
    assert_eq!(
        v["received"],
        serde_json::json!([{"start": 0, "end": 3 * q}]),
        "every acknowledged byte survives the kill"
    );
    // DENY: different bytes over an acknowledged range are a conflict
    let mut changed = signed[q..2 * q].to_vec();
    changed[0] ^= 1;
    assert_eq!(
        detail(&put(&h, &admin, &id, q, &changed, None).1),
        "MGT_UPLOAD_RANGE_CONFLICT"
    );
    // ALLOW: the same bytes again are idempotent, and the rest completes the whole artifact
    assert_eq!(put(&h, &admin, &id, q, &signed[q..2 * q], None).0, 200);
    let (s, b) = put(&h, &admin, &id, 3 * q, &signed[3 * q..], None);
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        json(&b)["received"],
        serde_json::json!([{"start": 0, "end": signed.len()}])
    );
    let (s, b) = complete(&h, &admin, &id);
    assert_eq!(s, 202, "{b}");
    let v = settled(&h, &admin, &id);
    if cfg!(feature = "bed-probe-root") {
        assert_eq!(v["state"], "verified", "{v}");
    } else {
        // the fixture policy is dropped in a default build (INV-DEP-52): past the step-4 whole-artifact digest check
        assert_eq!(
            (v["state"].as_str(), v["failure"]["step"].as_u64()),
            (Some("failed"), Some(10)),
            "{v}"
        );
    }
}

/// The ranges session `id`'s progress file proves now (what a restart reads), unbounded by size.
fn progress_of(h: &Arc<ClaimHost>, id: &str) -> Vec<(u64, u64)> {
    let p = h.packages.as_ref().unwrap();
    let uid = p.lock().sessions[id].upload_id;
    read_progress(&p.dir_of(id), &uid, u64::MAX, u64::MAX)
        .unwrap()
        .iter()
        .map(|r| (r.start, r.end))
        .collect()
}

/// SEAM-17 R43 conditions 2 and 5: a progress file that does not prove its ranges is not used. Two chunks are answered
/// 200, the agent is killed, and the file is then corrupted (one byte flipped), removed, replaced by another upload's
/// file, or replaced by a well-formed file of this upload whose range lies past `total_size`. DENY in every case: the
/// session resumes `open` with the last journalled ranges (none: chunks journal nothing), never the file's. ALLOW: the
/// client re-sends, the upload completes, and an intact file (the control) is used.
#[test]
fn a_progress_file_that_proves_nothing_falls_back_to_the_journal() {
    let signed = fixture("valid-signed-fixture.nvx");
    let q = signed.len() / 4;
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, signed.len());
    // (case, what the kill leaves in the upload directory, the ranges a restart resumes with)
    type Tamper = fn(&Path, &PackageUploadId, &[u8]);
    let cases: [(&str, Tamper, serde_json::Value); 5] = [
        (
            "intact",
            |_, _, _| {},
            serde_json::json!([{"start": 0, "end": 2 * q}]),
        ),
        (
            "corrupt",
            |dir, _, _| {
                let p = dir.join(PROGRESS_FILE);
                let mut b = fs::read(&p).unwrap();
                b[12] ^= 1;
                fs::write(&p, b).unwrap();
            },
            serde_json::json!([]),
        ),
        (
            "absent",
            |dir, _, _| fs::remove_file(dir.join(PROGRESS_FILE)).unwrap(),
            serde_json::json!([]),
        ),
        (
            "foreign",
            |dir, _, other| fs::write(dir.join(PROGRESS_FILE), other).unwrap(),
            serde_json::json!([]),
        ),
        (
            "past-total",
            |dir, uid, _| {
                let r = ByteRange {
                    start: 0,
                    end: u64::MAX,
                };
                fs::write(dir.join(PROGRESS_FILE), encode_progress(uid, &[r]).unwrap()).unwrap();
            },
            serde_json::json!([]),
        ),
    ];
    for (case, tamper, want) in cases {
        let d = tmp(&format!("progress-{case}"));
        let (id, uid, dir, other) = {
            let h = host(&d.0, card_facts());
            let (_, admin) = tokens(&h);
            let id = reserved(&h, &admin, "ik_progress_fb_01234", &body);
            for i in 0..2 {
                let (s, b) = put(&h, &admin, &id, i * q, &signed[i * q..(i + 1) * q], None);
                assert_eq!(s, 200, "{case}: {b}");
            }
            let p = h.packages.as_ref().unwrap();
            let uid = p.lock().sessions[&id].upload_id;
            // a well-formed file of another upload, for the same ranges
            let other_id =
                PackageUploadId::generate(&mut OsEntropy(aws_lc_rs::rand::SystemRandom::new()))
                    .unwrap();
            assert_ne!(other_id, uid);
            let other = encode_progress(
                &other_id,
                &[ByteRange {
                    start: 0,
                    end: 2 * q as u64,
                }],
            )
            .unwrap();
            (id.clone(), uid, p.dir_of(&id), other)
        };
        tamper(&dir, &uid, &other);
        let h = host(&d.0, card_facts());
        let admin = login(&h);
        let (s, b) = get(&h, &admin, &id);
        assert_eq!(s, 200, "{case}: {b}");
        let v = json(&b);
        assert_eq!(v["state"], "open", "{case}: {v}");
        assert_eq!(v["received"], want, "{case}");
        // ALLOW: the client re-sends what is missing and the upload completes
        let (s, b) = put(&h, &admin, &id, 0, &signed, None);
        assert_eq!(s, 200, "{case}: {b}");
        assert_eq!(
            progress_of(&h, &id),
            vec![(0, signed.len() as u64)],
            "{case}"
        );
        let (s, b) = complete(&h, &admin, &id);
        assert_eq!(s, 202, "{case}: {b}");
        // the verification the 202 started settles before this host and its directory are dropped, as in every other
        // completing test: one left running past the test aborted the test process at exit (SIGABRT after `ok`, u197)
        let v = settled(&h, &admin, &id);
        assert!(
            v["state"] == "verified" || v["state"] == "failed",
            "{case}: {v}"
        );
    }
}

/// SEAM-17 R43 condition 1 (concurrent chunks never acknowledge an unwritten range): chunk A at `[q, 2q)` is claimed and
/// half its body sent, then held; chunk B at `[0, q)` is answered 200 meanwhile. DENY: B's answer, GET and the progress
/// file (what a kill would leave) hold B's range only, never A's unwritten one. ALLOW: once A's body arrives, A's 200
/// and the file hold both, and a restart resumes with both.
#[test]
fn a_chunk_in_flight_is_never_acknowledged_by_another() {
    let d = tmp("in-flight");
    let signed = fixture("valid-signed-fixture.nvx");
    let q = signed.len() / 4;
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, signed.len());
    let id = {
        let h = host(&d.0, card_facts());
        let (_, admin) = tokens(&h);
        let id = reserved(&h, &admin, "ik_in_flight_0123456", &body);
        let a = request(
            "PUT",
            &format!("{UPLOADS_PATH}/{id}/chunks/{q}"),
            Some(&admin),
            &format!(
                "{CHUNK_SHA256_HEADER}: {}\r\n",
                hex(&sha256(&signed[q..2 * q]))
            ),
            &signed[q..2 * q],
        );
        let (first, rest) = a.split_at(a.len() - q / 2);
        let held = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (mut client, mut server) = tokio::io::duplex(4 * 1024 * 1024);
        let ha = Arc::clone(&h);
        let task = held.spawn(async move {
            session::respond(
                &mut server,
                vec![4, 192, 0, 2, 7],
                &ha,
                session::Authority::Node,
            )
            .await;
        });
        held.block_on(client.write_all(first)).unwrap();
        // A holds its claim: its range is in flight, its body not yet whole
        let claimed = || {
            !h.packages.as_ref().unwrap().lock().sessions[&id]
                .in_flight
                .is_empty()
        };
        for _ in 0..500 {
            if claimed() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(claimed(), "chunk A never claimed its range");
        // DENY: B is acknowledged with its own range only
        let (s, b) = put(&h, &admin, &id, 0, &signed[..q], None);
        assert_eq!(s, 200, "{b}");
        let only_b = serde_json::json!([{"start": 0, "end": q}]);
        assert_eq!(json(&b)["received"], only_b);
        assert_eq!(json(&get(&h, &admin, &id).1)["received"], only_b);
        assert_eq!(progress_of(&h, &id), vec![(0, q as u64)]);
        // ALLOW: A's body arrives; its 200 and the file hold both ranges
        let out = held.block_on(async {
            client.write_all(rest).await.unwrap();
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            out
        });
        held.block_on(task).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        let (_, a_body) = text.split_once("\r\n\r\n").unwrap();
        let both = serde_json::json!([{"start": 0, "end": 2 * q}]);
        assert_eq!(json(a_body)["received"], both);
        assert_eq!(progress_of(&h, &id), vec![(0, 2 * q as u64)]);
        id
    };
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    assert_eq!(
        json(&get(&h, &admin, &id).1)["received"],
        serde_json::json!([{"start": 0, "end": 2 * q}])
    );
}

/// S1.7 PR-2b, through the agent API: a verified upload survives a restart. The `pu_` session answers verified with the
/// same verification, its `0x8030` record is served for the digest, the staged tree is intact, and DELETE forgets the
/// session while the staged artifact stays. Needs the fixture policy: a `bed-probe-root` build.
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_verified_upload_survives_a_restart() {
    let d = tmp("staged-restart");
    let artifact = fixture("valid-signed-fixture.nvx");
    let before = {
        let h = host(&d.0, card_facts());
        let (_, admin) = tokens(&h);
        upload(
            &h,
            &admin,
            "ik_staged_0123456789",
            &reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len()),
            &artifact,
        )
    };
    assert_eq!(before["state"], "verified", "{before}");
    let id = before["upload_id"].as_str().unwrap().to_owned();
    // the restart: every Arc of the claim host, the packages store and the journal is gone
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    let (s, b) = get(&h, &admin, &id);
    assert_eq!(s, 200, "{b}");
    let v = json(&b);
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(v["verification"], before["verification"]);
    assert_eq!(v["verification"]["artifact_digest"], SIGNED_DIGEST);
    // staged/<digest> is known, from exactly one 0x8030 frame that names the session, and its tree is intact
    let p = h.packages.as_ref().unwrap();
    let digest = ArtifactDigest::from_str(SIGNED_DIGEST).unwrap();
    let rec = p
        .staged_record(&digest)
        .expect("the staged artifact is served");
    assert_eq!(
        (
            rec.upload_id.to_text(),
            rec.name.as_str(),
            rec.mode,
            rec.signature_status
        ),
        (
            id.clone(),
            "nv-stx-fixture",
            Mode::Production,
            SignatureCode::Verified
        )
    );
    let frames: Vec<u64> = p
        .journal
        .lock()
        .unwrap()
        .frames()
        .iter()
        .filter(|f| f.record_type == staged_rec::RECORD_TYPE)
        .map(|f| f.seq)
        .collect();
    assert_eq!(frames.len(), 1, "{frames:?}");
    assert!(
        (frames[0].saturating_sub(1)..=frames[0]).contains(&rec.verified_at_journal_seq),
        "{frames:?} {}",
        rec.verified_at_journal_seq
    );
    assert_eq!(staged(&d.0), vec![SIGNED_DIGEST.to_owned()]);
    let tree = d.0.join("packages/staged").join(SIGNED_DIGEST);
    assert!(tree.join("bin/nv-stxctl-fixture").is_file());
    // DELETE forgets the session; the staged artifact stays known
    assert_eq!(delete(&h, &admin, &id), 204);
    assert_eq!(detail(&get(&h, &admin, &id).1), "not_found");
    assert!(p.staged_record(&digest).is_ok());
    assert!(tree.join("bin/nv-stxctl-fixture").is_file());
    // review H1: the DELETE is durable, so a second restart does not bring the session back; the artifact stays known
    drop(h);
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    assert_eq!(detail(&get(&h, &admin, &id).1), "not_found");
    assert!(h.packages.as_ref().unwrap().staged_record(&digest).is_ok());
    assert!(tree.join("bin/nv-stxctl-fixture").is_file());
}

/// S1.7 PR-2b fail-closed start: a `staged/<digest>` tree no `0x8030` record names is removed at open, and a record
/// whose tree is missing is not served; ALLOW the recorded tree in the same store stays, intact and known.
#[test]
fn an_unrecorded_staged_tree_is_removed_at_start() {
    let d = tmp("staged-unrecorded");
    let (recorded, unrecorded, treeless) = (
        ArtifactDigest([0xaa; 32]),
        ArtifactDigest([0xbb; 32]),
        ArtifactDigest([0xcc; 32]),
    );
    {
        let h = host(&d.0, card_facts());
        let p = h.packages.as_ref().unwrap();
        let mut journal = p.journal.lock().unwrap();
        for digest in [recorded, treeless] {
            let rec = StagedArtifactRecord {
                artifact: digest.0,
                kind: ArtifactKind::Core,
                name: "nv-stx-fixture".to_owned(),
                version: "0.3.0".to_owned(),
                mode: Mode::Production,
                development_epoch: None,
                signature_status: SignatureCode::Verified,
                provenance_status: ProvenanceCode::Verified,
                signers: Vec::new(),
                builder: None,
                trust_generation: 1,
                trust_timestamp_sequence: None,
                platform_match: vec![PlatformFact::Triple],
                verified_at_journal_seq: 1,
                verifier_version: VERIFIER_VERSION.to_owned(),
                staged_state: StagedState::Staged,
                upload_id: PackageUploadId::from_bytes([1; 16]).unwrap(),
                owner: PrincipalId::from_bytes([2; 16]).unwrap(),
                release_id: "fixture-0.3.0".to_owned(),
                removal: None,
            };
            journal
                .append_batch(&[(
                    staged_rec::RECORD_TYPE,
                    staged_rec::PAYLOAD_VERSION,
                    staged_rec::encode(&rec).unwrap(),
                )])
                .unwrap();
        }
        drop(journal);
        for digest in [recorded, unrecorded] {
            let tree = d.0.join("packages/staged").join(digest.to_string());
            fs::create_dir_all(tree.join("bin")).unwrap();
            fs::write(tree.join("bin/tool"), b"tool").unwrap();
            fs::write(
                staged_manifest::path(&d.0.join("packages/staged"), &digest),
                b"{}",
            )
            .unwrap();
        }
        fs::write(d.0.join("packages/staged/stray.json"), b"{}").unwrap();
    }
    let h = host(&d.0, card_facts());
    let p = h.packages.as_ref().unwrap();
    // DENY: the unrecorded tree is gone, and neither it nor the treeless record is served
    assert_eq!(staged(&d.0), vec![recorded.to_string()]);
    // a kept manifest lives and dies with its tree's record; a stray file goes too
    assert_eq!(
        staged_manifests(&d.0),
        vec![format!("{recorded}{}", staged_manifest::SUFFIX)]
    );
    assert!(matches!(
        p.staged_record(&unrecorded),
        Err(StagedRefusal::NotServed)
    ));
    assert!(matches!(
        p.staged_record(&treeless),
        Err(StagedRefusal::NotServed)
    ));
    // ALLOW: the recorded tree stays, intact and known
    assert_eq!(
        p.staged_record(&recorded).ok().map(|r| r.artifact),
        Some(recorded.0)
    );
    assert_eq!(
        fs::read(
            d.0.join("packages/staged")
                .join(recorded.to_string())
                .join("bin/tool")
        )
        .unwrap(),
        b"tool"
    );
}

/// S1.7 PR-2a fail-closed start: after a restart an expired session, one whose artifact file was removed, an aborted one
/// (even with its directory put back) and one whose last record does not decode are all gone (404) with their
/// directories; the valid session in the same journal resumes. One whose file was truncated below its acknowledged
/// bytes never claims them: its progress file is not used (a range past the artifact's length, SEAM-17 R43 condition 2)
/// and it resumes with the journalled ranges, none, so the client re-sends every byte.
#[test]
fn resume_drops_what_it_cannot_prove() {
    let d = tmp("resume-drop");
    let artifact = fixture("valid-signed-fixture.nvx");
    let len = artifact.len();
    let half = len / 2;
    let body = |version: &str| reservation("core", version, SIGNED_DIGEST, len);
    let ids = {
        let h = host(&d.0, card_facts());
        let (_, admin) = tokens(&h);
        let start = |key: &str, b: &[u8]| {
            let id = reserved(&h, &admin, key, b);
            assert_eq!(put(&h, &admin, &id, 0, &artifact[..half], None).0, 200);
            id
        };
        let valid = start("ik_drop_valid_01234", &body("0.3.0"));
        let mut short = serde_json::from_slice::<serde_json::Value>(&body("0.3.1")).unwrap();
        short["expires_in_s"] = serde_json::json!(60);
        let expired = start("ik_drop_expired_0123", &serde_json::to_vec(&short).unwrap());
        let removed = start("ik_drop_removed_0123", &body("0.3.2"));
        let truncated = start("ik_drop_truncated_01", &body("0.3.3"));
        let aborted = start("ik_drop_aborted_0123", &body("0.3.4"));
        let undecodable = start("ik_drop_undecodable", &body("0.3.5"));
        // the aborted session's record is durable before 204, and its directory goes; put a full one back
        let (s, _, _) = ask(
            &h,
            request(
                "DELETE",
                &format!("{UPLOADS_PATH}/{aborted}"),
                Some(&admin),
                "",
                b"",
            ),
        );
        assert_eq!(s, 204);
        let dir = d.0.join("packages/uploads").join(&aborted);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(ARTIFACT_FILE), &artifact).unwrap();
        // the removed and truncated files
        fs::remove_file(
            d.0.join("packages/uploads")
                .join(&removed)
                .join(ARTIFACT_FILE),
        )
        .unwrap();
        File::options()
            .write(true)
            .open(
                d.0.join("packages/uploads")
                    .join(&truncated)
                    .join(ARTIFACT_FILE),
            )
            .unwrap()
            .set_len(u64::try_from(half).unwrap() - 1)
            .unwrap();
        // the undecodable session's last record: its journalled open record with an unknown key 14 added
        let p = h.packages.as_ref().unwrap();
        let mut journal = p.journal.lock().unwrap();
        let target = PackageUploadId::parse_text(&undecodable).unwrap();
        let mut payload = journal
            .frames()
            .iter()
            .rev()
            .find(|f| {
                f.record_type == progress::RECORD_TYPE
                    && progress::decode(&f.payload, f.payload_version)
                        .is_ok_and(|r| r.upload_id == target)
            })
            .unwrap()
            .payload
            .clone();
        assert_eq!(payload[0], 0xad, "a 13-entry map");
        payload[0] = 0xae;
        payload.extend_from_slice(&[0x0e, 0x00]);
        assert_eq!(
            progress::decode(&payload, 1),
            Err(progress::RecordError::UnknownKey)
        );
        journal
            .append_batch(&[(progress::RECORD_TYPE, 1, payload)])
            .unwrap();
        drop(journal);
        [valid, expired, removed, truncated, aborted, undecodable]
    };
    let [valid, expired, removed, truncated, aborted, undecodable] = ids;
    // the restart, an hour later on the wall clock: past the 60 s session's expiry, within the others'
    let h = host_at(&d.0, card_facts(), NOW_MS + 3_600_000);
    let admin = login(&h);
    for id in [&expired, &removed, &aborted, &undecodable] {
        let (s, b) = get(&h, &admin, id);
        assert_eq!((s, detail(&b)), (404, "not_found".to_owned()), "{id}");
    }
    // DENY: the truncated session claims none of the bytes its file lost
    let (s, b) = get(&h, &admin, &truncated);
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        (json(&b)["state"].clone(), json(&b)["received"].clone()),
        (serde_json::json!("open"), serde_json::json!([]))
    );
    assert_eq!(delete(&h, &admin, &truncated), 204);
    // ALLOW: the valid session in the same journal resumes, and its directory is the only one left
    let (s, b) = get(&h, &admin, &valid);
    assert_eq!(s, 200, "{b}");
    assert_eq!(json(&b)["state"], "open");
    assert_eq!(
        json(&b)["received"],
        serde_json::json!([{"start": 0, "end": half}])
    );
    assert_eq!(upload_dirs(&d.0), vec![valid.clone()]);
    // a dropped session's idempotency key is free again: it reserves a new session
    let fresh = reserved(&h, &admin, "ik_drop_expired_0123", &body("0.3.1"));
    assert_ne!(fresh, expired);
}

fn progress_frame(seq: u64, payload: Vec<u8>) -> Frame {
    Frame {
        flags: 0,
        seq,
        record_type: progress::RECORD_TYPE,
        payload_version: progress::PAYLOAD_VERSION,
        payload,
    }
}

fn progress_record(id: u8, state: ProgressState) -> UploadProgressRecord {
    UploadProgressRecord {
        upload_id: PackageUploadId::from_bytes([id; 16]).unwrap(),
        owner: PrincipalId::from_bytes([1; 16]).unwrap(),
        artifact_kind: ArtifactKind::Core,
        package_id: "p".to_owned(),
        release_id: "r".to_owned(),
        version: "v".to_owned(),
        expected_digest: [3; 32],
        total_size: NonZeroU64::new(10).unwrap(),
        expires_at_ms: NOW_MS,
        state,
        received: Vec::new(),
        idempotency_key: "ik_fold_0123456789".to_owned(),
        request_digest: [4; 32],
    }
}

/// The fold never resurrects: a record after a settled one, a record that changes the reservation and an undecodable
/// record drop their upload; a record that names no upload drops every upload. ALLOW: the last live record wins.
#[test]
fn the_progress_fold_keeps_only_what_it_can_prove() {
    let enc = |id, state| progress::encode(&progress_record(id, state)).unwrap();
    let mut grown = progress_record(1, ProgressState::Open);
    grown.received = vec![(0, 5)];
    let mut other_owner = progress_record(3, ProgressState::Open);
    other_owner.owner = PrincipalId::from_bytes([2; 16]).unwrap();
    let mut bad = enc(4, ProgressState::Open);
    bad[0] = 0xae;
    bad.extend_from_slice(&[0x0e, 0x00]);
    let frames = vec![
        progress_frame(1, enc(1, ProgressState::Open)),
        progress_frame(2, progress::encode(&grown).unwrap()),
        progress_frame(3, enc(2, ProgressState::Open)),
        progress_frame(4, enc(2, ProgressState::Aborted)),
        progress_frame(5, enc(2, ProgressState::Open)),
        progress_frame(6, enc(3, ProgressState::Open)),
        progress_frame(7, progress::encode(&other_owner).unwrap()),
        progress_frame(8, enc(4, ProgressState::Open)),
        progress_frame(9, bad),
        progress_frame(10, enc(5, ProgressState::Completing)),
    ];
    let folded = fold_progress(&frames);
    assert_eq!(
        folded,
        vec![grown, progress_record(5, ProgressState::Completing)]
    );
    // DENY: a record that names no upload (not CBOR) drops every upload, those before it included
    let mut poisoned = frames;
    poisoned.push(progress_frame(11, b"\xff\x00".to_vec()));
    assert!(fold_progress(&poisoned).is_empty());
    // and so does an unknown payload_version, whose bytes this agent cannot attribute
    let mut future = progress_frame(1, enc(6, ProgressState::Open));
    future.payload_version = 2;
    assert!(fold_progress(&[progress_frame(0, enc(7, ProgressState::Open)), future]).is_empty());
}

fn delete(h: &Arc<ClaimHost>, token: &str, id: &str) -> u16 {
    ask(
        h,
        request(
            "DELETE",
            &format!("{UPLOADS_PATH}/{id}"),
            Some(token),
            "",
            b"",
        ),
    )
    .0
}

/// The `0x0031` frames the journal holds, decoded.
fn progress_frames(store: &Arc<Mutex<Store>>) -> Vec<UploadProgressRecord> {
    store
        .lock()
        .unwrap()
        .frames()
        .iter()
        .filter(|f| f.record_type == progress::RECORD_TYPE)
        .map(|f| progress::decode(&f.payload, f.payload_version).unwrap())
        .collect()
}

/// Every owner the agent has, as `Store::compact`'s caller would pass them (identity floors hold no frame here).
fn compact(store: &Arc<Mutex<Store>>, only_when_due: bool) -> u64 {
    let mut s = store.lock().unwrap();
    if !only_when_due || s.compaction_due() {
        s.compact(&[&UploadProgressFold, &BootstrapFold]).unwrap();
    }
    s.usage().journal_used
}

/// XO ruling on PR-2a HIGH-1: 1,000 uploads, each settled (990 aborted after a chunk, 10 completed and verified or
/// refused), with the journal compacted whenever it is due (segments lowered to 16 KiB so it is due often), keep the
/// journal's state share under 64 KiB throughout, though they write over 2,000 `0x0031` batches (about 400 KB kept
/// whole, ten times the bound, without the owner); once compacted, no `0x0031` frame of a settled upload is left.
#[test]
fn a_thousand_settled_uploads_keep_the_journal_share_flat() {
    const BOUND: u64 = 64 * 1024;
    let d = tmp("flat");
    let (h, store) = host_with(&d.0, card_facts(), NOW_MS, BUDGETS);
    store.lock().unwrap().set_segment_max(16 * 1024);
    let (_, admin) = tokens(&h);
    let signed = fixture("valid-signed-fixture.nvx");
    let tiny = reservation("core", "0.3.0", SIGNED_DIGEST, 16);
    let full = reservation("core", "0.3.0", SIGNED_DIGEST, signed.len());
    let syncs_before = store.lock().unwrap().syncs();
    let (mut peak, mut at_500) = (0, 0);
    for i in 0..1000 {
        let key = format!("ik_flat_{i:012}");
        if i % 100 == 0 {
            let v = upload(&h, &admin, &key, &full, &signed);
            assert!(v["state"] == "verified" || v["state"] == "failed", "{v}");
        } else {
            let id = reserved(&h, &admin, &key, &tiny);
            assert_eq!(put(&h, &admin, &id, 0, &signed[..16], None).0, 200);
            assert_eq!(delete(&h, &admin, &id), 204);
        }
        let used = compact(&store, true);
        peak = peak.max(used);
        if i == 499 {
            at_500 = used;
        }
    }
    // at least two journal batches per upload (reserve and its settling record), each about 200 bytes
    let batches = store.lock().unwrap().syncs() - syncs_before;
    assert!(batches >= 2000, "{batches} batches");
    assert!(peak <= BOUND, "the state share peaked at {peak} B");
    assert!(at_500 <= BOUND && compact(&store, true) <= BOUND);
    // a last compaction leaves no settled upload's frame
    let after = compact(&store, false);
    assert!(after <= BOUND, "{after} B");
    assert!(
        progress_frames(&store).is_empty(),
        "{:?}",
        progress_frames(&store)
    );
}

/// XO ruling on PR-2a HIGH-1: after a compaction (a settled neighbour's frames gone, the open session folded to its
/// last record, its `open` reserve: chunks journal nothing, SEAM-17 R43) a restart still returns the same `pu_` session
/// with every acknowledged range, from its progress file.
#[test]
fn a_resume_after_compaction_keeps_the_session_and_its_ranges() {
    let d = tmp("resume-compact");
    let signed = fixture("valid-signed-fixture.nvx");
    let (q, half) = (signed.len() / 4, signed.len() / 2);
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, signed.len());
    let id = {
        let (h, store) = host_with(&d.0, card_facts(), NOW_MS, BUDGETS);
        let (_, admin) = tokens(&h);
        let id = reserved(&h, &admin, "ik_compact_resume_01", &body);
        assert_eq!(put(&h, &admin, &id, 0, &signed[..q], None).0, 200);
        assert_eq!(put(&h, &admin, &id, q, &signed[q..half], None).0, 200);
        let other = reservation("core", "0.3.1", SIGNED_DIGEST, signed.len());
        let gone = reserved(&h, &admin, "ik_compact_gone_0123", &other);
        assert_eq!(delete(&h, &admin, &gone), 204);
        // two reserves and the neighbour's abort; no chunk record
        assert_eq!(progress_frames(&store).len(), 3);
        compact(&store, false);
        let left = progress_frames(&store);
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(left[0].upload_id.to_text(), id);
        assert_eq!(left[0].received, Vec::<(u64, u64)>::new());
        id
    };
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    let (s, b) = get(&h, &admin, &id);
    assert_eq!(s, 200, "{b}");
    assert_eq!(json(&b)["state"], "open");
    assert_eq!(
        json(&b)["received"],
        serde_json::json!([{"start": 0, "end": half}])
    );
    assert_eq!(upload_dirs(&d.0), vec![id]);
}

/// SEAM-17 R43 condition 5 (journal bytes stay flat per upload; it replaced R42's record per chunk and PR-2a's
/// progress stride): chunks journal nothing. Four growing chunks and an identical re-send leave the journal's used
/// bytes and its `0x0031` records exactly as the reserve left them (one `open` record, no ranges), while the progress
/// file holds every acknowledged byte. After a restart GET shows every acknowledged byte, the client sends the rest,
/// and complete still sees and journals the full ranges (a lifecycle record).
#[test]
fn chunks_keep_the_journal_flat_and_the_progress_file_holds_every_ack() {
    let d = tmp("per-chunk");
    let signed = fixture("valid-signed-fixture.nvx");
    assert!(
        signed.len() > 1600,
        "the fixture holds four 400-byte chunks"
    );
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, signed.len());
    let id = {
        let (h, store) = host_with(&d.0, card_facts(), NOW_MS, BUDGETS);
        let (_, admin) = tokens(&h);
        let id = reserved(&h, &admin, "ik_perchunk_01234567", &body);
        let used = store.lock().unwrap().usage().journal_used;
        assert_eq!(progress_of(&h, &id), Vec::<(u64, u64)>::new());
        for at in [0, 400, 800, 1200] {
            assert_eq!(put(&h, &admin, &id, at, &signed[at..at + 400], None).0, 200);
            assert_eq!(progress_of(&h, &id), vec![(0, at as u64 + 400)]);
        }
        // an identical re-send is 200 and adds nothing
        assert_eq!(put(&h, &admin, &id, 400, &signed[400..800], None).0, 200);
        assert_eq!(
            json(&get(&h, &admin, &id).1)["received"],
            serde_json::json!([{"start": 0, "end": 1600}])
        );
        // the reserve's record only: no chunk wrote a journal byte
        assert_eq!(store.lock().unwrap().usage().journal_used, used);
        let recs = progress_frames(&store);
        assert_eq!(
            recs.iter().map(|r| r.received.clone()).collect::<Vec<_>>(),
            vec![vec![]]
        );
        id
    };
    let h = host(&d.0, card_facts());
    let admin = login(&h);
    assert_eq!(
        json(&get(&h, &admin, &id).1)["received"],
        serde_json::json!([{"start": 0, "end": 1600}])
    );
    let (s, b) = put(&h, &admin, &id, 1600, &signed[1600..], None);
    assert_eq!(s, 200, "{b}");
    let (s, b) = complete(&h, &admin, &id);
    assert_eq!(s, 202, "{b}");
    let v = settled(&h, &admin, &id);
    assert!(v["state"] == "verified" || v["state"] == "failed", "{v}");
}

/// XO ruling on PR-2a HIGH-1: while less than 256 KiB of the journal's state share is left (here a 512 KiB share
/// filled with real frames), DENY a reserve (ERR_RESERVE_EXHAUSTED); ALLOW a reserve with the share free, and at the
/// floor the open session's chunks (they journal nothing, SEAM-17 R43), a replay of its reservation, and the node's
/// other writes in the floor that is left.
#[test]
fn a_reserve_is_refused_near_the_journal_budget() {
    let d = tmp("floor");
    let budgets = Budgets {
        journal: 512 * 1024,
        ..BUDGETS
    };
    let (h, store) = host_with(&d.0, card_facts(), NOW_MS, budgets);
    let (_, admin) = tokens(&h);
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, 16);
    let id = reserved(&h, &admin, "ik_floor_first_0123", &body);
    let signed = fixture("valid-signed-fixture.nvx");
    assert_eq!(put(&h, &admin, &id, 0, &signed[..8], None).0, 200);
    {
        let mut s = store.lock().unwrap();
        while s.usage().journal_used + JOURNAL_FLOOR < s.usage().budgets.journal {
            s.append_batch(&[(0x0042, 1, vec![0u8; 32 * 1024])])
                .unwrap();
        }
        assert!(s.usage().journal_used < s.usage().budgets.journal);
    }
    let (s, b) = reserve(&h, &admin, "ik_floor_second_012", &body);
    assert_eq!(detail(&b), "ERR_RESERVE_EXHAUSTED", "{s} {b}");
    // DoD-2 EX-D0-04: the refusal names the exhausted budget, the journal's state share floor
    assert_eq!(json(&b)["params"]["budget"], "journal_floor", "{b}");
    // ALLOW: a chunk that grows the ranges writes no journal record, so the floor does not stop it
    let used = store.lock().unwrap().usage().journal_used;
    let (s, b) = put(&h, &admin, &id, 8, &signed[8..16], None);
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        json(&b)["received"],
        serde_json::json!([{"start": 0, "end": 16}])
    );
    assert_eq!(store.lock().unwrap().usage().journal_used, used);
    assert_eq!(put(&h, &admin, &id, 0, &signed[..8], None).0, 200);
    let (s, b) = reserve(&h, &admin, "ik_floor_first_0123", &body);
    assert_eq!(
        (s, json(&b)["upload_id"].as_str()),
        (201, Some(id.as_str()))
    );
    // ALLOW: the floor stays for the node's other writes
    store
        .lock()
        .unwrap()
        .append_batch(&[(0x0042, 1, vec![0u8; 1024])])
        .unwrap();
}

fn progress_refs(frames: &[Frame]) -> Vec<&Frame> {
    frames.iter().collect()
}

/// XO ruling on PR-2a HIGH-1, at the owner and the store's post-condition: a settled upload's group (A aborted) and an
/// upload with an undecodable record (D) are dropped whole; an open upload (B) keeps only its last frame; a completing
/// one (C) is kept. DENY: the post-condition refuses a partial whole-group drop and a whole-group drop of a type that is
/// not whole-group eligible, and `check` refuses a fold that loses an open session.
#[test]
fn the_progress_owner_drops_settled_groups_whole_and_check_keeps_open_ones() {
    let enc = |id, state| progress::encode(&progress_record(id, state)).unwrap();
    let mut grown = progress_record(2, ProgressState::Open);
    grown.received = vec![(0, 5)];
    let mut bad = enc(4, ProgressState::Open);
    bad[0] = 0xae;
    bad.extend_from_slice(&[0x0e, 0x00]);
    let ty = progress::RECORD_TYPE;
    let frames = vec![
        progress_frame(1, enc(1, ProgressState::Open)),
        progress_frame(2, enc(2, ProgressState::Open)),
        progress_frame(3, enc(1, ProgressState::Aborted)),
        progress_frame(4, progress::encode(&grown).unwrap()),
        progress_frame(5, enc(3, ProgressState::Completing)),
        progress_frame(6, enc(4, ProgressState::Open)),
        progress_frame(7, bad),
    ];
    let plan = fold::plan(&frames, &[&UploadProgressFold]).unwrap();
    let want: std::collections::BTreeSet<(u64, u16)> =
        [1, 2, 3, 6, 7].into_iter().map(|s| (s, ty)).collect();
    assert_eq!(plan.dropped, want);
    // DENY: dropping only A's last frame would resurrect its open record
    let partial = [(3, ty)].into_iter().collect();
    assert!(fold::postcondition(&frames, &[&UploadProgressFold], &partial).is_err());
    // DENY: a whole-group drop of a type outside WHOLE_GROUP_ELIGIBLE, even when its owner asks for it
    struct AllGo;
    impl FoldOwner for AllGo {
        fn record_types(&self) -> &'static [u16] {
            &[0x8060]
        }
        fn key(&self, _: &Frame) -> Result<Option<FoldKey>, FoldError> {
            Ok(Some(FoldKey(Vec::new())))
        }
        fn may_drop(&self, _: &Frame, _: &Frame) -> Result<bool, FoldError> {
            Ok(true)
        }
        fn drops_group(&self, _: &[&Frame]) -> Result<bool, FoldError> {
            Ok(true)
        }
        fn check(&self, _: &[&Frame], _: &[&Frame]) -> Result<(), FoldError> {
            Ok(())
        }
    }
    let accounts: Vec<Frame> = (1..=2)
        .map(|seq| Frame {
            record_type: 0x8060,
            ..progress_frame(seq, vec![0])
        })
        .collect();
    let plan = fold::plan(&accounts, &[&AllGo]).unwrap();
    assert_eq!(plan.dropped, [(1, 0x8060)].into_iter().collect());
    let all = [(1, 0x8060), (2, 0x8060)].into_iter().collect();
    assert!(fold::postcondition(&accounts, &[&AllGo], &all).is_err());
    // DENY: check refuses a folded set that lost B, the open session; ALLOW the planned set
    let full = progress_refs(&frames);
    let kept: Vec<&Frame> = full.iter().copied().filter(|f| f.seq == 5).collect();
    assert!(matches!(
        UploadProgressFold.check(&full, &kept),
        Err(FoldError::Refused(_))
    ));
    let planned: Vec<&Frame> = full
        .iter()
        .copied()
        .filter(|f| [4, 5].contains(&f.seq))
        .collect();
    assert_eq!(UploadProgressFold.check(&full, &planned), Ok(()));
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &to.join(e.file_name()));
        } else {
            fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

/// Every crash state of a compaction whose last `0x0031` frame belongs to an upload dropped whole: exactly one open
/// rule holds and it is not rule 5 (layout.rs's LOW-8 exempts whole-group types), the journal reopens writable, and
/// the open session is the one resumable upload.
#[test]
fn every_crash_state_of_a_whole_group_compaction_reopens() {
    let d = tmp("crash");
    let signed = fixture("valid-signed-fixture.nvx");
    let open_id = {
        let (h, _store) = host_with(&d.0, card_facts(), NOW_MS, BUDGETS);
        let (_, admin) = tokens(&h);
        let body = reservation("core", "0.3.0", SIGNED_DIGEST, signed.len());
        let id = reserved(&h, &admin, "ik_crash_open_012345", &body);
        assert_eq!(put(&h, &admin, &id, 0, &signed[..64], None).0, 200);
        let other = reservation("core", "0.3.1", SIGNED_DIGEST, signed.len());
        let gone = reserved(&h, &admin, "ik_crash_gone_abcdef", &other);
        assert_eq!(delete(&h, &admin, &gone), 204);
        id
    };
    let (src, src_audit) = (d.0.join("journal"), audit_dir_of(&d.0.join("journal")));
    let mut states = 0;
    for k in 1..400u64 {
        let e = tmp(&format!("crash-{k}"));
        let j = e.0.join("journal");
        copy_tree(&src, &j);
        if src_audit.exists() {
            copy_tree(&src_audit, &audit_dir_of(&j));
        }
        let mut s = Store::open_settled(&j, *node().as_bytes()).unwrap();
        failpoint::arm(k);
        let r = s.compact(&[&UploadProgressFold, &BootstrapFold]);
        let labels = failpoint::labels();
        failpoint::arm(0);
        drop(s);
        let crashed = labels.len() as u64 >= k;
        let held = layout::rules_holding(&j, &audit_dir_of(&j)).unwrap();
        assert_eq!(held.len(), 1, "{k} {labels:?}: {held:?}");
        assert_ne!(held[0], Rule::Five, "{k} {labels:?}");
        let s = Store::open_settled(&j, *node().as_bytes()).unwrap();
        assert!(s.read_only().is_none(), "{k}: {:?}", s.read_only());
        let live: Vec<String> = fold_progress(s.frames())
            .into_iter()
            .filter(|r| r.state.is_live())
            .map(|r| r.upload_id.to_text())
            .collect();
        assert_eq!(live, vec![open_id.clone()], "{k}");
        if !crashed {
            assert!(matches!(r, Ok(Some(_))), "{r:?}");
            break;
        }
        states += 1;
    }
    assert!(
        states >= 10,
        "the compaction ticks through its steps ({states})"
    );
}

/// S1.7 PR-3: the bytes `nv-stxctl plugins upload` sends (`nv_stx_mgmt_api::package::UploadClient`, `missing_chunks`
/// and the digest-derived keys, nothing hand-written here) drive one upload through the router: reserve (and its
/// replay), the first planned chunk only, a plan again from the server's `received` (the resume path), the rest,
/// complete, settle, show, delete, then the concealed not_found. A default build refuses the unsigned generic artifact
/// at step 10 (`DEP_SIGNATURE_REQUIRED`); a `bed-probe-root` build verifies the fixture-signed one.
#[test]
fn the_cli_requests_drive_an_upload_through_the_router() {
    use nv_stx_mgmt_api::package::{
        UploadBytes, UploadClient, complete_idempotency_key, missing_chunks,
        reserve_idempotency_key,
    };
    let bed = cfg!(feature = "bed-probe-root");
    let (facts, name, digest) = if bed {
        (card_facts(), "valid-signed-fixture.nvx", SIGNED_DIGEST)
    } else {
        (generic_facts(), "generic-x86-64-valid.nvx", GENERIC_DIGEST)
    };
    let d = tmp("cli");
    let h = host(&d.0, facts);
    let (_, admin) = tokens(&h);
    let artifact = fixture(name);
    let total = artifact.len() as u64;
    let digest = ArtifactDigest::from_str(digest).unwrap();
    let mut stream = [0u8; 32];
    stream
        .copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &artifact).as_ref());
    let bytes = UploadBytes {
        digest: &digest,
        total_size: total,
        stream_sha256: &stream,
    };
    let c = UploadClient {
        host_header: "node:7443",
        bearer: Some(&admin),
        user_agent: "nv-stxctl/test",
    };
    let send = |head: String, body: &[u8]| {
        let mut req = head.into_bytes();
        req.extend_from_slice(body);
        let (s, _, b) = ask(&h, req);
        (s, b)
    };
    let session = |b: &str| serde_json::from_str::<UploadSession>(b).unwrap();
    let reservation = serde_json::to_string(&UploadReservation {
        artifact_kind: ArtifactKind::Core,
        release: ReleaseIdentity {
            package_id: "nv-stx-fixture".to_owned(),
            release_id: "fixture-0.3.0".to_owned(),
            version: "0.3.0".to_owned(),
        },
        expected_digest: digest,
        total_size: total,
        expires_in_s: None,
    })
    .unwrap();
    let key = reserve_idempotency_key(&bytes);
    let (s, b) = send(c.reserve(&key, &reservation).unwrap(), b"");
    assert_eq!(s, 201, "{b}");
    let open = session(&b);
    let id = open.upload_id.clone();
    assert_eq!(
        (open.state, open.received.as_slice()),
        (UploadState::Open, &[][..])
    );
    // a retried run replays the same reservation (SEAM-17 INV-MGT-10)
    let (s, b) = send(c.reserve(&key, &reservation).unwrap(), b"");
    assert_eq!((s, session(&b).upload_id), (201, id.clone()), "{b}");

    // three chunks; only the first is sent before the session is read again
    let bound = open
        .max_chunk_bytes
        .min(u32::try_from(total.div_ceil(3)).unwrap());
    let plan = missing_chunks(total, &open.received, bound);
    assert_eq!(plan.len(), 3, "{plan:?}");
    let put = |r: ByteRange| {
        let bytes = &artifact[r.start as usize..r.end as usize];
        send(
            c.chunk_head(&id, r.start, &sha256(bytes), r.end - r.start)
                .unwrap(),
            bytes,
        )
    };
    let (s, b) = put(plan[0]);
    assert_eq!(s, 200, "{b}");
    let (s, b) = send(c.session(&id).unwrap(), b"");
    assert_eq!(s, 200, "{b}");
    let resumed = session(&b);
    assert_eq!(resumed.received, vec![plan[0]]);
    let rest = missing_chunks(total, &resumed.received, bound);
    assert_eq!(rest, plan[1..].to_vec());
    for r in rest {
        let (s, b) = put(r);
        assert_eq!(s, 200, "{b}");
    }
    assert!(
        missing_chunks(
            total,
            &session(&send(c.session(&id).unwrap(), b"").1).received,
            bound
        )
        .is_empty()
    );

    let (s, b) = send(
        c.complete(&id, &complete_idempotency_key(&bytes)).unwrap(),
        b"",
    );
    assert_eq!(s, 202, "{b}");
    let mut settled = session(&b);
    for _ in 0..500 {
        if settled.state != UploadState::Completing {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        let (s, b) = send(c.session(&id).unwrap(), b"");
        assert_eq!(s, 200, "{b}");
        settled = session(&b);
    }
    if bed {
        assert_eq!(settled.state, UploadState::Verified, "{settled:?}");
        assert_eq!(
            settled.verification.as_ref().map(|v| v.artifact_digest),
            Some(digest)
        );
    } else {
        assert_eq!(settled.state, UploadState::Failed, "{settled:?}");
        let f = settled.failure.as_ref().unwrap();
        assert_eq!(
            (f.code.as_str(), f.step),
            ("DEP_SIGNATURE_REQUIRED", Some(10))
        );
    }

    // show, delete, then the session is gone
    let (s, b) = send(c.session(&id).unwrap(), b"");
    assert_eq!((s, session(&b).state), (200, settled.state));
    let (s, b) = send(c.delete(&id).unwrap(), b"");
    assert_eq!((s, b.as_str()), (204, ""));
    let (s, b) = send(c.session(&id).unwrap(), b"");
    assert_eq!(
        (s, json(&b)["code"].as_str()),
        (404, Some("not_found")),
        "{b}"
    );
}

/// A claim host whose packages store verifies under a development card's mode (S1.8 task 3), on that card's journal;
/// the claim host's node is the store's (the audit-only door refuses another node's event).
fn dev_pkg_host(d: &Path) -> (Arc<ClaimHost>, crate::devmode::tests::DevCard) {
    dev_pkg_host_with(d, generic_facts())
}

/// [`dev_pkg_host`] verifying with `facts`; every acknowledged chunk is in its session's progress file (SEAM-17 R43),
/// so a reopen over the same `d` resumes a session with its ranges (a restart of the agent).
fn dev_pkg_host_with(
    d: &Path,
    facts: PlatformFacts,
) -> (Arc<ClaimHost>, crate::devmode::tests::DevCard) {
    let c = crate::devmode::tests::dev_card(&d.join("card"), true);
    let trust = d.join("trust");
    fs::create_dir_all(&trust).unwrap();
    fs::write(trust.join("policy.json"), fixture("policy-fixture.json")).unwrap();
    let packages = d.join("packages");
    fs::create_dir_all(&packages).unwrap();
    let p = PackageHost::open(
        &packages,
        trust.join("policy.json"),
        facts,
        NOW_MS,
        c.dyn_journal(),
    )
    .unwrap()
    .with_devmode(Some(Arc::clone(&c.dev)));
    let node = NodeId::from_bytes(crate::devmode::tests::NODE).unwrap();
    let h = ClaimHost::open(c.dyn_journal(), node, 1_762_400_000_000)
        .unwrap()
        .0;
    (Arc::new(h.with_packages(Some(Arc::new(p)))), c)
}

/// The `0x8030` records in the card's journal.
fn staged_records(c: &crate::devmode::tests::DevCard) -> Vec<StagedArtifactRecord> {
    c.frames()
        .iter()
        .filter(|f| f.record_type == staged_rec::RECORD_TYPE)
        .map(|f| staged_rec::decode(&f.payload, f.payload_version).unwrap())
        .collect()
}

/// SEAM-19 INV-DEP-11, INV-DEP-14 (S1.8 task 3). DENY: the unsigned generic-x86-64-valid is refused at step 10
/// `DEP_SIGNATURE_REQUIRED` while the node is in `Production`. ALLOW: after a local enable (`Development`, epoch 2)
/// the same bytes are verified and staged with signature `not_required_development` and a `0x8030` record of mode
/// `development` at epoch 2. DENY: after the disable (`ProductionIneligible`, epoch 3) the production policy is back
/// and the bytes are refused again.
#[test]
fn unsigned_code_is_staged_only_in_development() {
    let d = tmp("dev-unsigned");
    let (h, c) = dev_pkg_host(&d.0);
    let (_, admin) = tokens(&h);
    let artifact = fixture("generic-x86-64-valid.nvx");
    let body = reservation("core", "0.3.0", GENERIC_DIGEST, artifact.len());
    let v = upload(&h, &admin, "ik_devprod_0123456789", &body, &artifact);
    assert_eq!(
        (
            v["state"].as_str(),
            v["failure"]["code"].as_str(),
            v["failure"]["step"].as_u64()
        ),
        (Some("failed"), Some("DEP_SIGNATURE_REQUIRED"), Some(10)),
        "{v}"
    );
    assert!(staged(&d.0).is_empty());
    // ALLOW
    c.dev
        .enable(
            crate::devmode::tests::ROOT,
            &crate::devmode::tests::request(Some("area")),
        )
        .unwrap();
    let v = upload(&h, &admin, "ik_devmode_0123456789", &body, &artifact);
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(
        v["verification"]["signature_status"],
        "not_required_development"
    );
    assert_eq!(staged(&d.0), vec![GENERIC_DIGEST.to_owned()]);
    let recs = staged_records(&c);
    assert_eq!(recs.len(), 1);
    assert_eq!(
        (recs[0].mode, recs[0].development_epoch),
        (Mode::Development, Some(2))
    );
    // DENY: the disabled node (ProductionIneligible) keeps the production policy
    c.dev.disable(crate::devmode::tests::ROOT, "done").unwrap();
    let v = upload(&h, &admin, "ik_devdisab_012345678", &body, &artifact);
    assert_eq!(
        (v["failure"]["code"].as_str(), v["failure"]["step"].as_u64()),
        (Some("DEP_SIGNATURE_REQUIRED"), Some(10)),
        "{v}"
    );
    assert_eq!(staged_records(&c).len(), 1);
}

/// `plugin-v10-v12-pass.nvx`: an unsigned bucket plugin (BF3 target, `platform-fixture.json`) that passes every step-8
/// check under node authority and the interim node ceilings (its expect file, `tools/fixture-ref/nvx.py` v11).
const PLUGIN_DIGEST: &str =
    "sha256:1a57a4499f6d4272ef2c559251bc300c10af5ea4052f2800ff61b6d7b4fbad98";

/// SEAM-16 INV-EXT-08 OD-EXT-34, SEAM-19 INV-DEP-14 (S1.8 / WP-D0-08, EX-D0-07), ALLOW: in `Development` (epoch 2)
/// the unsigned plugin passes step 8 against the interim node ceilings the agent supplies and is staged, its view and
/// its `0x8030` record carrying signature `not_required_development` and provenance `unverified`.
#[test]
fn an_unsigned_plugin_is_staged_in_development_under_the_interim_node_ceilings() {
    let d = tmp("dev-plugin");
    let (h, c) = dev_pkg_host_with(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    c.dev
        .enable(
            crate::devmode::tests::ROOT,
            &crate::devmode::tests::request(Some("area")),
        )
        .unwrap();
    let artifact = fixture("plugin-v10-v12-pass.nvx");
    let body = reservation("plugin", "0.3.0", PLUGIN_DIGEST, artifact.len());
    let v = upload(&h, &admin, "ik_devplugin_01234567", &body, &artifact);
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(
        (
            v["verification"]["artifact_digest"].as_str(),
            v["verification"]["signature_status"].as_str(),
            v["verification"]["provenance_status"].as_str()
        ),
        (
            Some(PLUGIN_DIGEST),
            Some("not_required_development"),
            Some("unverified")
        ),
        "{v}"
    );
    assert_eq!(staged(&d.0), vec![PLUGIN_DIGEST.to_owned()]);
    let recs = staged_records(&c);
    assert_eq!(recs.len(), 1);
    assert_eq!(
        (
            recs[0].kind,
            recs[0].mode,
            recs[0].development_epoch,
            recs[0].signature_status,
            recs[0].provenance_status
        ),
        (
            ArtifactKind::Plugin,
            Mode::Development,
            Some(2),
            SignatureCode::NotRequiredDevelopment,
            ProvenanceCode::Unverified
        )
    );
}

/// SEAM-19 INV-DEP-11, SEAM-16 INV-EXT-06 (S1.8 / WP-D0-08, EX-D0-07), DENY: in `Production`, under the shipped
/// pre-release trust policy (a non-fixture class, honoured by every build, so verification runs past the no-policy
/// refusal), the same unsigned plugin passes step 8 (the interim node ceilings apply in both modes) and is refused at
/// step 10 `DEP_SIGNATURE_REQUIRED` for its missing release envelope; nothing is staged and no `0x8030` record is
/// written.
#[test]
fn an_unsigned_plugin_is_refused_in_production() {
    let d = tmp("prod-plugin");
    let (h, c) = dev_pkg_host_with(&d.0, card_facts());
    fs::write(d.0.join("trust/policy.json"), shipped_anchors()).unwrap();
    let (_, admin) = tokens(&h);
    let artifact = fixture("plugin-v10-v12-pass.nvx");
    let body = reservation("plugin", "0.3.0", PLUGIN_DIGEST, artifact.len());
    let v = upload(&h, &admin, "ik_prodplugin_0123456", &body, &artifact);
    assert_eq!(
        (
            v["state"].as_str(),
            v["failure"]["code"].as_str(),
            v["failure"]["step"].as_u64(),
            v["failure"]["detail"].as_str()
        ),
        (
            Some("failed"),
            Some("DEP_SIGNATURE_REQUIRED"),
            Some(10),
            Some("no release envelope")
        ),
        "{v}"
    );
    assert!(staged(&d.0).is_empty(), "{:?}", staged(&d.0));
    assert!(staged_records(&c).is_empty());
}

/// `plugin-worker-rpc.nvx` (`tools/fixture-ref/nvx.py` v12): a dev0-noop-like unsigned bucket plugin whose only `abi`
/// key is `worker_rpc` 1.0, as `nv-stx-plugin pack` writes it.
const WORKER_PLUGIN_DIGEST: &str =
    "sha256:c9393cea7d5d1f0a778c6c7984750e3d090817c3acd3785a57d18deb3d724e25";

/// The plugin verified on the card facts (no worker host installed) on `basis`, in Development under node authority
/// and the interim node ceilings, as the agent's staging verifies: `None` if accepted, else code, step and detail.
fn verify_worker_plugin(
    basis: AbiBasis<'_>,
    mode: AdmissionMode,
) -> Option<(&'static str, u8, String)> {
    let artifact = fixture("plugin-worker-rpc.nvx");
    let facts = card_facts();
    let trust = TrustPolicy::from_json(&shipped_anchors()).unwrap();
    let ceilings = Ceilings::interim_node().unwrap();
    let p = VerificationPolicy {
        mode,
        trust: Some(&trust),
        platform: &facts,
        abi_basis: basis,
        staging_budget_bytes: MAX_TOTAL_SIZE,
        expected_digest: Some(WORKER_PLUGIN_DIGEST.parse().unwrap()),
        now_unix_s: Some(NOW_MS / 1000),
        install_authority: nv_stx_package::InstallAuthority::Node,
        ceilings: Some(&ceilings),
    };
    match verify_stream(
        artifact.as_slice(),
        &p,
        &mut nv_stx_package::verify::DiscardSink,
    ) {
        Ok(_) => None,
        Err(e) => {
            let r = e.rejection().unwrap();
            Some((r.code.as_str(), r.step(), r.detail.clone()))
        }
    }
}

/// nv-stx ruling R2 (ADMIN §5.2 L196, L200; EX-D0-07, S1.8), ALLOW: on the card of EX-D0-07, whose installed host is the
/// agent alone (no worker host, so no `worker_rpc` in `installed_abis`), the unsigned dev0-noop-like plugin uploaded in
/// `Development` (epoch 2) is staged against the platform release's host ABIs, and its view names the basis
/// `platform_release`. The release's inventory is checked against the reference's `abis-platform-release.json`, written
/// from the seam text (SEAM-16 §3.4.2, SEAM-17 §5), not from the constants under test.
#[test]
fn a_worker_rpc_plugin_is_staged_against_the_platform_release_on_a_core_only_node() {
    let facts = card_facts();
    assert!(
        !facts.installed_abis.contains_key("worker_rpc"),
        "{:?}",
        facts.installed_abis
    );
    let reference: BTreeMap<String, Vec<String>> =
        serde_json::from_slice(&fixture("abis-platform-release.json")).unwrap();
    assert_eq!(platform_release_abis(), reference);
    let d = tmp("worker-plugin");
    let (h, c) = dev_pkg_host_with(&d.0, facts);
    let (_, admin) = tokens(&h);
    c.dev
        .enable(
            crate::devmode::tests::ROOT,
            &crate::devmode::tests::request(Some("area")),
        )
        .unwrap();
    let artifact = fixture("plugin-worker-rpc.nvx");
    let body = reservation("plugin", "0.3.0", WORKER_PLUGIN_DIGEST, artifact.len());
    let v = upload(&h, &admin, "ik_wrkplugin_01234567", &body, &artifact);
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(
        (
            v["verification"]["artifact_digest"].as_str(),
            v["verification"]["signature_status"].as_str(),
            v["verification"]["abi_basis"].as_str()
        ),
        (
            Some(WORKER_PLUGIN_DIGEST),
            Some("not_required_development"),
            Some("platform_release")
        ),
        "{v}"
    );
    // the served view only: the view still deserializes into SEAM-17's type, and the record keeps its v1 fields
    let session: UploadSession = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(
        session.verification.map(|r| r.abi_basis),
        Some("platform_release".to_owned())
    );
    assert_eq!(staged(&d.0), vec![WORKER_PLUGIN_DIGEST.to_owned()]);
    let recs = staged_records(&c);
    assert_eq!(recs.len(), 1);
    assert_eq!(
        (recs[0].kind, recs[0].mode, recs[0].development_epoch),
        (ArtifactKind::Plugin, Mode::Development, Some(2))
    );
}

/// nv-stx ruling R2 (ADMIN §5.2 L200), DENY: the same artifact on the same core-only card, checked on the installation
/// basis (the installed host, `installed_host_abis()`), is refused at step 6 with `DEP_ABI_INCOMPATIBLE`: no worker host
/// is installed, and that is never "nothing to check". The paired positive is staging's basis on the same inputs.
#[test]
fn the_installed_host_basis_refuses_the_worker_rpc_plugin_on_a_core_only_node() {
    let dev2 = AdmissionMode::Development {
        epoch: NonZeroU64::new(2).unwrap(),
    };
    assert_eq!(
        verify_worker_plugin(AbiBasis::InstalledHost, dev2),
        Some(("DEP_ABI_INCOMPATIBLE", 6, "abi worker_rpc 1.0".to_owned()))
    );
    let release = platform_release_abis();
    assert_eq!(
        verify_worker_plugin(AbiBasis::PlatformRelease(&release), dev2),
        None
    );
    // production on staging's basis: step 6 passes, and the missing release envelope refuses at step 10
    assert_eq!(
        verify_worker_plugin(
            AbiBasis::PlatformRelease(&release),
            AdmissionMode::Production
        ),
        Some((
            "DEP_SIGNATURE_REQUIRED",
            10,
            "no release envelope".to_owned()
        ))
    );
}

/// SEAM-19 INV-DEP-14 (S1.8 task 3), DENY: an outcome verified under development epoch 2 is not journalled once the
/// node has moved on (a disable to epoch 3 lands between verification and journalling): the session settles `failed`
/// with `DEP_MODE_EPOCH_STALE`, its `failed` record and `ext.package.rejected` audit record are journalled, no `0x8030`
/// is written and the tree this verification created is removed. PRESERVE: with no transition in between the same
/// two steps stage it.
#[test]
fn a_stale_development_epoch_never_stages() {
    let d = tmp("dev-stale");
    let (h, c) = dev_pkg_host(&d.0);
    let (_, admin) = tokens(&h);
    let artifact = fixture("generic-x86-64-valid.nvx");
    let body = reservation("core", "0.3.0", GENERIC_DIGEST, artifact.len());
    c.dev
        .enable(
            crate::devmode::tests::ROOT,
            &crate::devmode::tests::request(Some("area")),
        )
        .unwrap();
    let p = Arc::clone(h.packages.as_ref().unwrap());
    // the session fully received, verified by hand so a transition can land before the journalling
    let received = |key: &str| {
        let id = reserved(&h, &admin, key, &body);
        let (s, b) = put(&h, &admin, &id, 0, &artifact, None);
        assert_eq!(s, 200, "{b}");
        let r = p.lock().sessions.get(&id).unwrap().reservation.clone();
        let staged = p.verify_and_stage(&id, &r).unwrap();
        assert!(staged.created);
        assert!(matches!(
            staged.verified.mode,
            AdmissionMode::Development { .. }
        ));
        (id, staged)
    };
    let journal = |id: &str, s: Staged| {
        let mut inner = p.lock();
        let Inner {
            sessions,
            staged,
            ops,
            ..
        } = &mut *inner;
        p.journal_verified(sessions.get(id).unwrap(), staged, ops, s)
    };
    // DENY
    let (id, s) = received("ik_devstale_01234567");
    c.dev.disable(crate::devmode::tests::ROOT, "done").unwrap();
    let before = c.frames().len();
    let failure = journal(&id, s).unwrap_err();
    assert_eq!(failure.code, "DEP_MODE_EPOCH_STALE");
    assert!(staged(&d.0).is_empty(), "{:?}", staged(&d.0));
    assert!(staged_records(&c).is_empty());
    let new: Vec<_> = c.frames()[before..].to_vec();
    let failed: Vec<_> = new
        .iter()
        .filter(|f| f.record_type == progress::RECORD_TYPE)
        .map(|f| {
            progress::decode(&f.payload, f.payload_version)
                .unwrap()
                .state
        })
        .collect();
    assert_eq!(failed, vec![ProgressState::Failed]);
    assert_eq!(
        new.iter()
            .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            .count(),
        1
    );
    // PRESERVE: a fresh card in Development, no transition in between
    let d2 = tmp("dev-stale-preserve");
    let (h2, c2) = dev_pkg_host(&d2.0);
    let (_, admin2) = tokens(&h2);
    c2.dev
        .enable(
            crate::devmode::tests::ROOT,
            &crate::devmode::tests::request(Some("area")),
        )
        .unwrap();
    let p2 = Arc::clone(h2.packages.as_ref().unwrap());
    let id = reserved(&h2, &admin2, "ik_devfresh_01234567", &body);
    assert_eq!(put(&h2, &admin2, &id, 0, &artifact, None).0, 200);
    let r = p2.lock().sessions.get(&id).unwrap().reservation.clone();
    let s = p2.verify_and_stage(&id, &r).unwrap();
    let mut inner = p2.lock();
    let Inner {
        sessions,
        staged: st,
        ops,
        ..
    } = &mut *inner;
    let v = p2
        .journal_verified(sessions.get(&id).unwrap(), st, ops, s)
        .unwrap();
    assert_eq!(v.signature_status, "not_required_development");
    drop(inner);
    assert_eq!(staged_records(&c2).len(), 1);
    assert_eq!(staged(&d2.0), vec![GENERIC_DIGEST.to_owned()]);
}

/// A local enable on the test card.
fn dev_enable(c: &crate::devmode::tests::DevCard) -> crate::devmode::ModeState {
    c.dev
        .enable(
            crate::devmode::tests::ROOT,
            &crate::devmode::tests::request(Some("area")),
        )
        .unwrap()
}

/// SEAM-19 §3.21 "mark unsigned and development_only installations ineligible" (S1.8 task 7, ruling R2; CT-DEP-18,
/// unit half). ALLOW: a development-verified artifact is served in `Development` at its epoch, and its session is
/// verified. DENY: after the disable `staged_record` refuses it `DEP_DEV_ONLY_ARTIFACT` and its session shows `failed`
/// with that code; a fresh enable at a new epoch does not make it eligible again, and neither does a restart. The
/// derivation writes nothing (still one `0x8030`). ALLOW: a new verification in the new epoch journals a record that
/// supersedes the ineligible one.
#[test]
fn ct_dep_18_a_development_artifact_is_ineligible_outside_its_epoch() {
    let d = tmp("dev-ineligible");
    let digest = ArtifactDigest::from_str(GENERIC_DIGEST).unwrap();
    let artifact = fixture("generic-x86-64-valid.nvx");
    let body = reservation("core", "0.3.0", GENERIC_DIGEST, artifact.len());
    let dev_only = Err(StagedRefusal::Ineligible(dep::DEP_DEV_ONLY_ARTIFACT));
    let id = {
        let (h, c) = dev_pkg_host(&d.0);
        let (_, admin) = tokens(&h);
        dev_enable(&c);
        let v = upload(&h, &admin, "ik_develig_0123456789", &body, &artifact);
        assert_eq!(v["state"], "verified", "{v}");
        let id = v["upload_id"].as_str().unwrap().to_owned();
        let p = Arc::clone(h.packages.as_ref().unwrap());
        // ALLOW: in Development at epoch 2
        assert_eq!(
            p.staged_record(&digest)
                .map(|r| (r.mode, r.development_epoch)),
            Ok((Mode::Development, Some(2)))
        );
        // DENY: after the disable (ProductionIneligible at 3)
        let after = c.dev.disable(crate::devmode::tests::ROOT, "done").unwrap();
        assert_eq!(after.mode, NodeMode::ProductionIneligible);
        assert_eq!(p.staged_record(&digest).map(|r| r.artifact), dev_only);
        let s = json(&get(&h, &admin, &id).1);
        assert_eq!(
            (
                s["state"].as_str(),
                s["failure"]["code"].as_str(),
                s["verification"].is_null()
            ),
            (Some("failed"), Some("DEP_DEV_ONLY_ARTIFACT"), true),
            "{s}"
        );
        // DENY: a fresh enable at epoch 4 is another epoch
        assert_eq!(dev_enable(&c).epoch.get(), 4);
        assert_eq!(p.staged_record(&digest).map(|r| r.artifact), dev_only);
        assert_eq!(json(&get(&h, &admin, &id).1)["state"], "failed");
        // nothing was rewritten: the one 0x8030 record, still development at 2
        let recs = staged_records(&c);
        assert_eq!(
            recs.iter()
                .map(|r| (r.mode, r.development_epoch))
                .collect::<Vec<_>>(),
            vec![(Mode::Development, Some(2))]
        );
        id
    };
    // DENY: a restart (still Development at 4) restores the verified session and still reports it ineligible
    let (h, c) = dev_pkg_host(&d.0);
    let admin = login(&h);
    assert_eq!(c.dev.state().epoch.get(), 4);
    let p = Arc::clone(h.packages.as_ref().unwrap());
    assert_eq!(p.staged_record(&digest).map(|r| r.artifact), dev_only);
    let s = json(&get(&h, &admin, &id).1);
    assert_eq!(s["failure"]["code"], "DEP_DEV_ONLY_ARTIFACT", "{s}");
    // ALLOW: verified again in epoch 4, a new record supersedes the ineligible one
    let v = upload(&h, &admin, "ik_develig_epoch4_0123", &body, &artifact);
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(
        p.staged_record(&digest)
            .map(|r| (r.mode, r.development_epoch)),
        Ok((Mode::Development, Some(4)))
    );
    assert_eq!(staged_records(&c).len(), 2);
}

/// Ruling R2's rule: a production-verified record is eligible in every state; a development-verified one only in
/// `Development` at its own epoch.
#[test]
fn only_its_own_development_epoch_makes_a_development_record_eligible() {
    let at = |mode, e| {
        Some(ModeState {
            mode,
            epoch: nv_stx_types::generation::DevelopmentEpoch::new(e).unwrap(),
        })
    };
    for mode in NodeMode::ALL {
        assert!(eligible(Mode::Production, None, at(mode, 3)), "{mode:?}");
        let want = mode == NodeMode::Development;
        assert_eq!(
            eligible(Mode::Development, Some(3), at(mode, 3)),
            want,
            "{mode:?}"
        );
        assert!(!eligible(Mode::Development, Some(2), at(mode, 3)));
        assert!(!eligible(Mode::Development, None, at(mode, 3)));
    }
    assert!(eligible(Mode::Production, None, None));
    assert!(!eligible(Mode::Development, Some(3), None));
}

/// PRESERVE (ruling R2): a production-verified (signed) artifact stays served through an enable and a disable. The
/// fixture key is trusted only through a fixture-class policy, which only a `bed-probe-root` build honours.
#[cfg(feature = "bed-probe-root")]
#[test]
fn ct_dep_18_a_production_artifact_stays_eligible_across_mode_changes() {
    let d = tmp("dev-prod-eligible");
    let (h, c) = dev_pkg_host_with(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    let artifact = fixture("valid-signed-fixture.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_prodelig_012345678",
        &reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len()),
        &artifact,
    );
    assert_eq!(v["state"], "verified", "{v}");
    let id = v["upload_id"].as_str().unwrap().to_owned();
    let digest = ArtifactDigest::from_str(SIGNED_DIGEST).unwrap();
    let p = Arc::clone(h.packages.as_ref().unwrap());
    dev_enable(&c);
    c.dev.disable(crate::devmode::tests::ROOT, "done").unwrap();
    assert_eq!(c.dev.state().mode, NodeMode::ProductionIneligible);
    assert_eq!(
        p.staged_record(&digest).map(|r| r.mode),
        Ok(Mode::Production)
    );
    assert_eq!(json(&get(&h, &admin, &id).1)["state"], "verified");
}

/// SEAM-17 §3.14.2 "Mode change" (S1.8 task 7, ruling R3; MED-1 of #1027). DENY: a session reserved in `Production`
/// and completed after an enable is refused 409 kind `fenced` `DEP_MODE_EPOCH_STALE`, settles `failed` with its
/// `failed` record journalled, and stages nothing; so is a session reserved before a restart whose enable landed while
/// it was open. PRESERVE: a session reserved and completed in the same mode and epoch is verified and staged.
#[test]
fn a_session_completes_only_under_the_mode_it_was_reserved_under() {
    let d = tmp("dev-bound");
    let artifact = fixture("generic-x86-64-valid.nvx");
    let body = reservation("core", "0.3.0", GENERIC_DIGEST, artifact.len());
    let (id, before_restart) = {
        let (h, c) = dev_pkg_host(&d.0);
        let (_, admin) = tokens(&h);
        // DENY: reserved and fully received in Production at 1, completed in Development at 2
        let id = reserved(&h, &admin, "ik_devbound_01234567", &body);
        assert_eq!(put(&h, &admin, &id, 0, &artifact, None).0, 200);
        dev_enable(&c);
        let (s, b) = complete(&h, &admin, &id);
        assert_eq!(
            (s, json(&b)["code"].as_str(), detail(&b).as_str()),
            (409, Some("fenced"), "DEP_MODE_EPOCH_STALE"),
            "{b}"
        );
        let v = json(&get(&h, &admin, &id).1);
        assert_eq!(
            (v["state"].as_str(), v["failure"]["code"].as_str()),
            (Some("failed"), Some("DEP_MODE_EPOCH_STALE")),
            "{v}"
        );
        // S6-R16 DENY: the fenced complete creates no operation (no 0x0040 record, none served or named)
        assert!(v.get("operation_id").is_none(), "{v}");
        assert!(op_frames(&h).is_empty());
        assert!(
            h.packages
                .as_ref()
                .unwrap()
                .operations(PrincipalId::from_bytes([0x5a; 16]).unwrap(), true)
                .unwrap()
                .is_empty()
        );
        assert!(staged(&d.0).is_empty());
        assert!(staged_records(&c).is_empty());
        let last = c
            .frames()
            .iter()
            .rev()
            .find(|f| f.record_type == progress::RECORD_TYPE)
            .map(|f| {
                progress::decode(&f.payload, f.payload_version)
                    .unwrap()
                    .state
            });
        assert_eq!(last, Some(ProgressState::Failed));
        // the second session: reserved and received in Development at 2, then the node is disabled while it is open
        let id = reserved(&h, &admin, "ik_devbound_restart_01", &body);
        assert_eq!(put(&h, &admin, &id, 0, &artifact, None).0, 200);
        c.dev.disable(crate::devmode::tests::ROOT, "done").unwrap();
        (id, c.frames().len())
    };
    // DENY: after a restart the resumed session keeps its reservation's binding (Development at 2), not this start's
    // mode (ProductionIneligible at 3)
    let (h, c) = dev_pkg_host(&d.0);
    assert_eq!(c.frames().len(), before_restart, "nothing written at start");
    let admin = login(&h);
    let v = json(&get(&h, &admin, &id).1);
    assert_eq!(v["state"], "open", "the session resumed: {v}");
    let (s, b) = complete(&h, &admin, &id);
    assert_eq!(
        (s, detail(&b).as_str()),
        (409, "DEP_MODE_EPOCH_STALE"),
        "{b}"
    );
    assert!(staged(&d.0).is_empty());
    // PRESERVE: reserved and completed in Development at 4
    dev_enable(&c);
    let v = upload(&h, &admin, "ik_devbound_same_0123", &body, &artifact);
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(staged(&d.0), vec![GENERIC_DIGEST.to_owned()]);
}

/// The pre-release policy `xtask package-core` bakes into the core package (WP-D0-02 task 4).
fn shipped_anchors() -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/trust/pre-release.trust-policy.json"),
    )
    .unwrap()
}

/// WP-D0-02 task 4 (SEAM-19 §3.15). ALLOW: with no operator policy the built-in anchors are the policy, in any build.
#[test]
fn builtin_anchors_apply_when_no_operator_policy_exists() {
    let d = tmp("builtin-allow");
    let builtin = d.0.join("share/trust/policy.json");
    fs::create_dir_all(builtin.parent().unwrap()).unwrap();
    fs::write(&builtin, shipped_anchors()).unwrap();
    let operator = d.0.join("etc/trust/policy.json");
    let p = load_trust(&operator, Some(&builtin)).expect("the built-in anchors");
    assert_eq!(
        p.policy_class,
        nv_stx_package::trust::PolicyClass::PreRelease
    );
    assert!(
        p.roots
            .iter()
            .any(|k| k.key_id == "nvstx-prerelease-root-2026-11"),
        "{:?}",
        p.roots.iter().map(|k| &k.key_id).collect::<Vec<_>>()
    );
    // no operator policy and no built-in anchors: no policy (production then refuses at step 10)
    assert!(load_trust(&operator, None).is_none());
    assert!(load_trust(&operator, Some(&d.0.join("absent.json"))).is_none());
}

/// DENY: an operator policy that exists always decides, so a damaged one fails closed and never falls back to the
/// built-in anchors. PRESERVE: a readable operator policy is the one used even when the built-in anchors exist.
#[test]
fn an_operator_policy_overrides_the_builtin_anchors_and_never_falls_back() {
    let d = tmp("builtin-deny");
    let builtin = d.0.join("builtin.json");
    fs::write(&builtin, shipped_anchors()).unwrap();
    let operator = d.0.join("operator.json");
    fs::write(&operator, b"{ not a policy").unwrap();
    assert!(load_trust(&operator, Some(&builtin)).is_none());
    // a directory where the policy file should be is unreadable, not absent: still no fallback
    let dir = d.0.join("operator-dir");
    fs::create_dir_all(&dir).unwrap();
    assert!(load_trust(&dir, Some(&builtin)).is_none());
    // PRESERVE: a valid operator policy is chosen over garbage built-in anchors
    fs::write(&operator, shipped_anchors()).unwrap();
    fs::write(&builtin, b"garbage").unwrap();
    assert!(load_trust(&operator, Some(&builtin)).is_some());
}

/// DENY (SEAM-19 INV-DEP-52): built-in anchors of the fixture class are dropped by a default build like an operator
/// fixture policy, so baking the wrong file into a package cannot make a card trust the fixture key.
#[cfg(not(feature = "bed-probe-root"))]
#[test]
fn fixture_class_builtin_anchors_are_dropped_in_a_default_build() {
    let d = tmp("builtin-fixture");
    let builtin = d.0.join("policy.json");
    fs::write(&builtin, fixture("policy-fixture.json")).unwrap();
    assert!(load_trust(&d.0.join("absent.json"), Some(&builtin)).is_none());
}

/// The upload route verifies under the built-in anchors when the state has no trust policy. The fixture key needs a
/// fixture-class policy, which only a `bed-probe-root` build honours.
#[cfg(feature = "bed-probe-root")]
#[test]
fn an_upload_verifies_under_the_builtin_anchors() {
    let d = tmp("builtin-upload");
    let store = Arc::new(Mutex::new(
        Store::open_settled_with(&d.0.join("journal"), *node().as_bytes(), BUDGETS).unwrap(),
    ));
    let j: Arc<Mutex<dyn Journal>> = store;
    let share = d.0.join("share");
    fs::create_dir_all(share.join("trust")).unwrap();
    fs::write(
        share.join(BUILTIN_TRUST_REL),
        fixture("policy-fixture.json"),
    )
    .unwrap();
    let packages = d.0.join("packages");
    fs::create_dir_all(&packages).unwrap();
    let p = PackageHost::open(
        &packages,
        d.0.join("trust/policy.json"),
        card_facts(),
        NOW_MS,
        Arc::clone(&j),
    )
    .unwrap()
    .with_builtin_trust(share.join(BUILTIN_TRUST_REL));
    let h = Arc::new(
        ClaimHost::open(j, node(), 1_762_400_000_000)
            .unwrap()
            .0
            .with_packages(Some(Arc::new(p))),
    );
    let (_, admin) = tokens(&h);
    let artifact = fixture("valid-signed-fixture.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_builtin_trust_012",
        &reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len()),
        &artifact,
    );
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(v["verification"]["signature_status"], "verified");
}

/// WP-D1-03 (#1466 review M1; XO ruling (a), 8 November 2026): `start_core_update` gates on the staged record's
/// eligibility and kind, journals the plan's `0x8041` record, and queues the updater's request only for an all-pass
/// plan, naming that record's seq. DENY: an unserved digest, a non-core artifact, a development-verified core outside
/// its epoch and the product's sourceless plan each queue nothing (the plan's refusal is journalled); a second start
/// while one is in flight is refused. ALLOW: an eligible core with every check passing (a test double) is queued.
#[test]
fn a_core_update_queues_only_an_eligible_core_with_an_all_pass_plan() {
    use crate::upgrade::start::tests::AllPass;
    use crate::upgrade::start::{BOOTSTRAP_FROM_DIGEST, NoSources};
    use nv_stx_config::core_update::CoreUpdateRequest;
    use nv_stx_config::upgrade_record as urec;
    const CORE_MANIFEST: &[u8] = br#"{"artifact_kind":"core","name":"nv-stx-core"}"#;
    const PLUGIN_MANIFEST: &[u8] = br#"{"artifact_kind":"plugin","name":"p"}"#;
    const DEV_MANIFEST: &[u8] = br#"{"artifact_kind":"core","name":"nv-stx-core-dev"}"#;
    let core = ArtifactDigest(sha256(CORE_MANIFEST));
    let plugin = ArtifactDigest(sha256(PLUGIN_MANIFEST));
    let dev_core = ArtifactDigest(sha256(DEV_MANIFEST));
    let d = tmp("core-update");
    {
        let h = host(&d.0, card_facts());
        let p = h.packages.as_ref().unwrap();
        let mut journal = p.journal.lock().unwrap();
        for (digest, kind, mode, epoch) in [
            (core, ArtifactKind::Core, Mode::Production, None),
            (plugin, ArtifactKind::Plugin, Mode::Production, None),
            (dev_core, ArtifactKind::Core, Mode::Development, Some(1)),
        ] {
            let rec = StagedArtifactRecord {
                artifact: digest.0,
                kind,
                name: "nv-stx-fixture".to_owned(),
                version: "0.3.0".to_owned(),
                mode,
                development_epoch: epoch,
                signature_status: SignatureCode::Verified,
                provenance_status: ProvenanceCode::Verified,
                signers: Vec::new(),
                builder: None,
                trust_generation: 1,
                trust_timestamp_sequence: None,
                platform_match: vec![PlatformFact::Triple],
                verified_at_journal_seq: 1,
                verifier_version: VERIFIER_VERSION.to_owned(),
                staged_state: StagedState::Staged,
                upload_id: PackageUploadId::from_bytes([1; 16]).unwrap(),
                owner: PrincipalId::from_bytes([2; 16]).unwrap(),
                release_id: "fixture-0.3.0".to_owned(),
                removal: None,
            };
            journal
                .append_batch(&[(
                    staged_rec::RECORD_TYPE,
                    staged_rec::PAYLOAD_VERSION,
                    staged_rec::encode(&rec).unwrap(),
                )])
                .unwrap();
        }
        drop(journal);
        for (digest, m) in [
            (core, CORE_MANIFEST),
            (plugin, PLUGIN_MANIFEST),
            (dev_core, DEV_MANIFEST),
        ] {
            let staged_dir = d.0.join("packages/staged");
            fs::create_dir_all(staged_dir.join(digest.to_string()).join("bin")).unwrap();
            staged_manifest::write(&staged_dir, &digest, m, "t").unwrap();
        }
    }
    let h = host(&d.0, card_facts());
    let p = h.packages.as_ref().unwrap();
    let queue = d.0.join("queue");
    fs::create_dir_all(&queue).unwrap();
    let queued = || fs::read_dir(&queue).unwrap().count();
    let upgrades = |p: &PackageHost| -> Vec<urec::CoreUpgradeRecord> {
        p.journal
            .lock()
            .unwrap()
            .frames()
            .iter()
            .filter(|f| f.record_type == urec::RECORD_TYPE)
            .map(|f| urec::decode(&f.payload, f.payload_version).unwrap())
            .collect()
    };
    // DENY: nothing journalled or queued before a plan exists
    let unknown = ArtifactDigest([0xdd; 32]);
    assert_eq!(
        p.start_core_update(&unknown, &queue, (0, 0), &AllPass)
            .unwrap_err(),
        CoreUpdateRefusal::Code(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(
        p.start_core_update(&plugin, &queue, (0, 0), &AllPass)
            .unwrap_err(),
        CoreUpdateRefusal::Code(err::ERR_FAILED_PREREQUISITE)
    );
    assert_eq!(
        p.start_core_update(&dev_core, &queue, (0, 0), &AllPass)
            .unwrap_err(),
        CoreUpdateRefusal::Code(dep::DEP_DEV_ONLY_ARTIFACT)
    );
    assert!(upgrades(p).is_empty());
    assert_eq!(queued(), 0);
    // DENY: the product's sources fail the plan closed; the refusal is journalled, nothing is queued
    let Err(CoreUpdateRefusal::Plan { code, upgrade_id }) =
        p.start_core_update(&core, &queue, (0, 0), &NoSources)
    else {
        panic!("a sourceless plan must be refused");
    };
    assert_eq!(code, dep::DEP_NOT_READY);
    let recs = upgrades(p);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].upgrade_id, upgrade_id);
    assert_eq!(recs[0].state, urec::StateCode::FailedBeforeBoundary);
    assert_eq!(recs[0].from_digest, BOOTSTRAP_FROM_DIGEST);
    assert_eq!(queued(), 0);
    // ALLOW: an eligible core with an all-pass plan is queued, naming its started record's seq and manifest
    let s = p
        .start_core_update(&core, &queue, (0, 0), &AllPass)
        .unwrap();
    let recs = upgrades(p);
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[1].state, urec::StateCode::Started);
    assert_eq!(recs[1].upgrade_id, s.upgrade_id);
    assert_eq!(queued(), 1);
    let req = CoreUpdateRequest::parse(&fs::read(s.request.as_ref().unwrap()).unwrap()).unwrap();
    assert_eq!(req.journal_seq, s.journal_seq);
    assert_eq!(req.upgrade_id, s.upgrade_id);
    assert_eq!(req.artifact, core);
    assert_eq!(req.manifest, CORE_MANIFEST);
    let started_seq = p
        .journal
        .lock()
        .unwrap()
        .frames()
        .iter()
        .rfind(|f| f.record_type == urec::RECORD_TYPE)
        .unwrap()
        .seq;
    assert_eq!(started_seq, s.journal_seq);
    // DENY: one upgrade at a time
    assert_eq!(
        p.start_core_update(&core, &queue, (0, 0), &AllPass)
            .unwrap_err(),
        CoreUpdateRefusal::Code(err::ERR_FAILED_PREREQUISITE)
    );
    assert_eq!(queued(), 1);
}

/// #1473 review M1 (XO: HIGH, fail closed): a development core is planned, journalled and queued with the mode's read
/// lock held, so no disable can land between its eligibility check and its queued request. ALLOW: in Development at
/// its epoch the core is queued, and while the plan runs a transition would have to wait. DENY: once disabled, a
/// development core queues nothing (a disable racing the start lands before the re-check or after the queue write,
/// never between them).
#[test]
fn a_disable_never_lands_between_a_core_updates_check_and_its_queue() {
    use crate::upgrade::start::{Check, PlanInputs, PlanSources};
    use nv_stx_config::upgrade_record::Drain;
    use std::cell::Cell;
    struct Probe<'a> {
        dev: &'a crate::devmode::DevMode,
        blocked: Cell<bool>,
    }
    impl PlanSources for Probe<'_> {
        fn target_identity(&self, _: &PlanInputs<'_>) -> Check {
            Check::Pass("test double".to_owned())
        }
        fn cpu_bsp_abi(&self, _: &PlanInputs<'_>) -> Check {
            Check::Pass("test double".to_owned())
        }
        fn generations(&self, _: &PlanInputs<'_>) -> Result<(u64, u64), Check> {
            Ok((0, 1))
        }
        fn resources(&self, _: &PlanInputs<'_>) -> Check {
            Check::Pass("test double".to_owned())
        }
        fn drain(&self, _: &PlanInputs<'_>) -> Result<Drain, Check> {
            self.blocked.set(self.dev.transition_blocked());
            Ok(Drain::NotRequired)
        }
    }
    let d = tmp("core-update-race");
    let digest = ArtifactDigest::from_str(GENERIC_DIGEST).unwrap();
    let artifact = fixture("generic-x86-64-valid.nvx");
    let body = reservation("core", "0.3.0", GENERIC_DIGEST, artifact.len());
    let (h, c) = dev_pkg_host(&d.0);
    let (_, admin) = tokens(&h);
    dev_enable(&c);
    let v = upload(&h, &admin, "ik_corerace_0123456789", &body, &artifact);
    assert_eq!(v["state"], "verified", "{v}");
    let p = Arc::clone(h.packages.as_ref().unwrap());
    let queue = d.0.join("queue");
    fs::create_dir_all(&queue).unwrap();
    let probe = Probe {
        dev: &c.dev,
        blocked: Cell::new(false),
    };
    // ALLOW: queued at epoch 2, and a transition was held off while the plan ran
    let s = p
        .start_core_update(&digest, &queue, (0, 0), &probe)
        .unwrap();
    assert!(
        probe.blocked.get(),
        "the plan ran without the mode's read lock"
    );
    assert!(
        !c.dev.transition_blocked(),
        "the lock is released after the queue write"
    );
    let req = nv_stx_config::core_update::CoreUpdateRequest::parse(
        &fs::read(s.request.as_ref().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(req.expected_development_epoch.get(), 2);
    // DENY: after the disable the development core is refused before any plan, and nothing more is queued
    c.dev.disable(crate::devmode::tests::ROOT, "done").unwrap();
    assert_eq!(
        p.start_core_update(&digest, &queue, (0, 0), &probe)
            .unwrap_err(),
        CoreUpdateRefusal::Code(dep::DEP_DEV_ONLY_ARTIFACT)
    );
    assert_eq!(fs::read_dir(&queue).unwrap().count(), 1);
}

/// SEAM-19 §3.15 step 7's "or supplied" on the staging path (rulings R1, R2), over the reference's v13 goldens.
mod supplied;

/// SEAM-19 §3.28.2 step 7 through the dependencies (the XO's ruling, 12 Nov 2026), over the reference's v15 goldens.
mod vendor_linked;

// S4.13 slice 2: the admitted-native document over a real signed nvidia-shim release (R34 (2), R-S413-2b)
mod admitted_native;

/// EX-D0-04: the staged artifact's configuration descriptor, inspected before configure or install.
mod staged_get;
