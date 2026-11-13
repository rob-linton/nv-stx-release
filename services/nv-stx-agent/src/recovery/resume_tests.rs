//! `POST /v1/recovery/resume` (WP-D1-18 slice 3, SEAM-17 §3.19 Resume row), end to end through
//! `recovery::socket::respond` over a host journal, on the slice 1b test bed ([`super::login_tests`]), with a packages
//! store and a provider set attached (no ticker: the test reads whether a reconcile is owed). Each DENY is paired with
//! the ALLOW on the same fixture, and each checks that no audit frame was written and no reconcile asked.

use std::path::Path;
use std::sync::{Arc, Mutex};

use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{
    Assurance, MemSessionStore, NodeLifetimes, PrincipalStanding, Restriction, Sessions,
};
use nv_stx_config::bootstrap::Providers;
use nv_stx_mgmt_api::recovery::{
    self as rp, EvidenceSection, RECOVERY_RESUME_PATH, RecoveryResumed, b64url_encode,
};
use nv_stx_telemetry::audit::kinds::MGT_RECOVERY_RESUMED;
use nv_stx_telemetry::audit::proto::{MgtOrigin, actor::Actor, audit_details::Details};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, NodeId, PrincipalId, RealmId};

use super::evidence_tests::{assert_no_material, assert_refused, claimed_token, node_text};
use super::login_tests::{
    Kp, NODE_BYTES, challenge, events, get, json, mgmt, rec, session_req, set_policy, tmp, token,
};
use crate::bootstrap_store::Journal;
use crate::journal::store::{AUDIT_RECORD, Store};
use crate::mgmt::local::{ClaimHost, Factor};
use crate::mgmt::package::PackageHost;
use crate::mgmt::providers::{ProviderSet, SupervisorConfig};

/// The bodiless `POST /v1/recovery/resume`, with `bearer` when given.
fn resume_req(bearer: Option<&str>) -> Vec<u8> {
    let auth = bearer.map_or(String::new(), |t| format!("authorization: Bearer {t}\r\n"));
    format!(
        "POST {RECOVERY_RESUME_PATH} HTTP/1.1\r\nhost: localhost\r\n{auth}content-length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// A generic host's platform facts (the packages store only needs well-formed ones here).
pub(super) fn facts() -> nv_stx_package::PlatformFacts {
    nv_stx_package::PlatformFacts {
        deployment_profile: nv_stx_package::DeploymentProfile::GenericHost,
        host_class: Some("generic-x86_64-nvme".to_owned()),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        cpu_features: Vec::new(),
        glibc: "2.35".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: std::collections::BTreeMap::new(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    }
}

/// A claim host over `j` for `node`, with a packages store over the same journal and a provider set with no ticker,
/// whose owed reconcile the test reads.
fn resume_host(
    d: &Path,
    j: Arc<Mutex<dyn Journal>>,
    node: NodeId,
    devmode: Option<Arc<crate::devmode::DevMode>>,
) -> (Arc<ClaimHost>, Arc<ProviderSet>) {
    let packages = d.join("packages");
    std::fs::create_dir_all(&packages).unwrap();
    let p = PackageHost::open(
        &packages,
        d.join("no-trust-policy.json"),
        facts(),
        1_762_400_000_000,
        Arc::clone(&j),
    )
    .unwrap();
    let bed = d.join("bed");
    let set = Arc::new(ProviderSet::new(
        Providers::default(),
        Box::new(move |spec| SupervisorConfig::bed(&bed, 0, spec)),
    ));
    p.set_providers(Arc::clone(&set));
    let h = ClaimHost::open(j, node, 1_762_400_000_000)
        .unwrap()
        .0
        .with_devmode(devmode)
        .with_packages(Some(Arc::new(p)));
    (Arc::new(h), set)
}

/// A host over a real store in `d`.
fn store_host(d: &Path) -> (Arc<ClaimHost>, Arc<ProviderSet>) {
    std::fs::create_dir_all(d).unwrap();
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), NODE_BYTES).unwrap(),
    ));
    resume_host(d, j, NodeId::from_bytes(NODE_BYTES).unwrap(), None)
}

/// The `mgt.recovery.resumed` events of the host's journal.
fn resumed(h: &Arc<ClaimHost>) -> Vec<nv_stx_telemetry::audit::proto::AuditEvent> {
    events(h)
        .into_iter()
        .filter(|e| e.kind_code == MGT_RECOVERY_RESUMED)
        .collect()
}

/// The registry row's `audit_code` (the oracle for [`super::resume::ACTION_RECOVERY_RESUME`]).
fn registry_audit_code() -> Option<u16> {
    nv_stx_mgmt_api::ROUTES
        .iter()
        .find(|r| r.path_template == RECOVERY_RESUME_PATH)
        .and_then(|r| r.audit_code)
}

/// The gate (CT-MGT-33 unit part). DENY, each with its registered status and a non-empty problem, no new audit frame
/// and no reconcile asked: no token (from uid 0 and from uid 1000), this node's `nvx1a_` and another node's `nvx1v_`
/// recovery token, 401 `AUZ_TOKEN_INVALID` on the recovery socket; the recovery token on `agent.mgmt`, 401; a node
/// session asking on `agent.mgmt`, 421 `MGT_AUTHORITY_MISMATCH`; a resume with a body, 400 `ERR_MALFORMED_MESSAGE`.
/// ALLOW: this node's recovery session on the recovery socket, 200, one record and a reconcile asked.
#[test]
fn recovery_resume_needs_this_nodes_recovery_session() {
    let d = tmp("resume-gate");
    let (h, set) = store_host(&d.0);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    let principal = PrincipalId::from_bytes([0x0F; 16]).unwrap();
    let node_token = h
        .issue_session(
            &principal,
            &nv_stx_auth::local::LoginName::new("admin").unwrap(),
            CredentialGeneration::FIRST,
            Restriction::None,
            Factor::Password,
        )
        .unwrap()
        .access_token
        .expose()
        .to_owned();
    let other = NodeId::from_bytes([0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77]).unwrap();
    let elsewhere = Sessions::new(
        MemSessionStore::default(),
        other,
        [1; 16],
        NodeLifetimes::DEFAULT,
    )
    .issue(
        CredentialId::from_bytes([0x11; 16]).unwrap(),
        principal,
        RealmId::from_bytes([0x22; 16]).unwrap(),
        Audience::Recovery(other),
        Assurance::new(1, 1 << 1).unwrap(),
        PrincipalStanding {
            credential_generation: CredentialGeneration::FIRST,
            policy_generation: 1,
        },
        0,
    )
    .unwrap()
    .access
    .text()
    .to_owned();
    assert!(elsewhere.starts_with("nvx1v_"));
    let admin = claimed_token(&h);
    let before = events(&h).len();
    let nothing_done = |case: &str| {
        assert_eq!(
            events(&h).len(),
            before,
            "{case}: an audit frame was written"
        );
        assert!(!set.reconcile_is_owed(), "{case}: a reconcile was asked");
    };
    for (case, uid, bearer) in [
        ("no token (node-root)", 0, None),
        ("no token (uid 1000)", 1000, None),
        ("node nvx1a_", 1000, Some(node_token.as_str())),
        (
            "another node's recovery token",
            1000,
            Some(elsewhere.as_str()),
        ),
    ] {
        let r = rec(&h, uid, &resume_req(bearer));
        assert_refused(case, &r, "AUZ_TOKEN_INVALID");
        assert!(r.1.contains("www-authenticate: Bearer"), "{case}");
        nothing_done(case);
    }
    let r = mgmt(&h, &resume_req(Some(&tok)));
    assert_refused("the recovery token on agent.mgmt", &r, "AUZ_TOKEN_INVALID");
    nothing_done("the recovery token on agent.mgmt");
    let r = mgmt(&h, &resume_req(Some(&admin)));
    assert_refused("a node session on agent.mgmt", &r, "MGT_AUTHORITY_MISMATCH");
    nothing_done("a node session on agent.mgmt");
    let with_body = format!(
        "POST {RECOVERY_RESUME_PATH} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {tok}\r\n\
         content-length: 2\r\n\r\n{{}}"
    );
    let r = rec(&h, 1000, with_body.as_bytes());
    assert_refused("a resume with a body", &r, "ERR_MALFORMED_MESSAGE");
    nothing_done("a resume with a body");
    // ALLOW
    let (s, _, body) = rec(&h, 1000, &resume_req(Some(&tok)));
    assert_eq!(s, 200, "{body}");
    assert_eq!(resumed(&h).len(), 1);
    assert_eq!(events(&h).len(), before + 1);
    assert!(set.reconcile_is_owed());
}

/// ALLOW: this node's recovery session gets 200 with `RecoveryResumed` (decoded strictly): the node, `resumed_at`,
/// `reconcile_requested` true (a provider set is attached), the providers section read through the packages store, and
/// the readiness the `GET /v1/readiness` builder gives. Exactly one new audit frame, `mgt.recovery.resumed` (0x0007000F)
/// with action 83 (the registry row's audit_code), `origin_flags` bit 1, origin recovery, the session's principal and
/// session as actor, the node as target, and the session key's `key_id`; the provider set owes a reconcile. Neither the
/// body nor the record holds the recovery public key, the token or the challenge nonce (positive controls: the node in
/// the body, the key_id in the record). `GET /v1/recovery` lists resume possible, and a second resume writes its own
/// record (naturally repeatable).
#[test]
fn recovery_resume_audits_first_then_asks_the_ticker_and_answers_readiness() {
    let d = tmp("resume-allow");
    let (h, set) = store_host(&d.0);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let ch = challenge(&h, 1000, &a.key_id());
    let nonce = ch["challenge"].as_str().unwrap().to_owned();
    let sig = a.sign(ch["audience"].as_str().unwrap(), &nonce);
    let (s, _, b) = rec(&h, 1000, &session_req(&a.key_id(), &nonce, &sig));
    assert_eq!(s, 201, "{b}");
    let login = json(&b);
    let tok = login["recovery_token"].as_str().unwrap().to_owned();
    let before = events(&h).len();
    assert!(!set.reconcile_is_owed());
    let (s, head, body) = rec(&h, 1000, &resume_req(Some(&tok)));
    assert_eq!(s, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    let v: RecoveryResumed = serde_json::from_str(&body).unwrap();
    let node = node_text(NODE_BYTES);
    assert_eq!(v.node_id, node);
    assert!(v.resumed_at.as_str().ends_with('Z'));
    assert!(v.reconcile_requested);
    assert!(
        matches!(v.providers, EvidenceSection::Available(_)),
        "{body}"
    );
    let want = crate::mgmt::session::readiness_body(&h).unwrap();
    assert_eq!(v.readiness.node_id, node);
    assert_eq!(
        (
            &v.readiness.management,
            &v.readiness.data,
            &v.readiness.roles
        ),
        (&want.management, &want.data, &want.roles)
    );
    assert_eq!(v.readiness.development, want.development);
    // a readable count is a number, the one GET /v1/readiness's builder reads
    assert_eq!(v.readiness.installed_count, Some(want.installed_count));
    assert!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["readiness"]["installed_count"]
            .is_u64(),
        "{body}"
    );
    // the record, written once, then the reconcile
    assert!(set.reconcile_is_owed(), "no reconcile was asked");
    let all = events(&h);
    assert_eq!(all.len(), before + 1, "exactly one new audit frame");
    let ev = all.last().unwrap();
    assert_eq!(ev.kind_code, MGT_RECOVERY_RESUMED);
    assert_eq!(ev.kind_code, 0x0007_000F);
    assert_eq!(super::resume::ACTION_RECOVERY_RESUME, 83);
    assert_eq!(
        registry_audit_code().map(u32::from),
        Some(ev.action),
        "the record's action is the registry row's audit_code"
    );
    assert_eq!(ev.origin_flags, super::login::ORIGIN_RECOVERY_ROLE);
    let Some(Actor::Principal(p)) = ev.actor.as_ref().and_then(|a| a.actor.clone()) else {
        panic!("the actor is not the recovery principal: {ev:?}");
    };
    assert_eq!(
        PrincipalId::from_bytes(<[u8; 16]>::try_from(p.principal_id.as_slice()).unwrap())
            .unwrap()
            .to_text(),
        login["session"]["principal"]["principal_id"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        CredentialId::from_bytes(<[u8; 16]>::try_from(p.session_id.as_slice()).unwrap())
            .unwrap()
            .to_text(),
        login["session"]["session_id"].as_str().unwrap()
    );
    let target = ev.target.as_ref().unwrap();
    assert_eq!(target.resource_kind, "node");
    assert_eq!(
        target.scope.as_ref().unwrap().node_id,
        NODE_BYTES.to_vec(),
        "the node is the target"
    );
    let Some(Details::MgtRecoveryResumed(m)) = ev.details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("no resume details: {ev:?}");
    };
    assert_eq!(
        m.common.as_ref().unwrap().origin,
        MgtOrigin::Recovery as i32
    );
    assert_eq!(m.common.as_ref().unwrap().operation_name, "recovery.resume");
    assert!(m.reconcile_requested);
    assert_eq!(m.key_id, a.key_id());
    // no secret material, in the body or the record's exact bytes
    let payload = {
        let g = h.recovery.journal().lock().unwrap();
        g.frames()
            .iter()
            .rev()
            .find(|f| f.record_type == AUDIT_RECORD)
            .unwrap()
            .payload
            .clone()
    };
    assert!(
        payload
            .windows(a.key_id().len())
            .any(|w| w == a.key_id().as_bytes()),
        "positive control: the record names the key_id"
    );
    assert!(
        body.contains(&node),
        "positive control: the body names the node"
    );
    assert_no_material(&body, &a.pk(), "the recovery public key");
    assert!(!body.contains(&b64url_encode(&a.pk())));
    let nonce_bytes = rp::b64url_decode(&nonce).unwrap();
    assert_no_material(&body, &nonce_bytes, "the nonce");
    for (what, secret) in [
        ("the public key", a.pk().to_vec()),
        ("the nonce", nonce_bytes.clone()),
        ("the token", tok.as_bytes().to_vec()),
        ("the nonce text", nonce.as_bytes().to_vec()),
    ] {
        for w in secret.windows(16) {
            assert!(
                !payload.windows(16).any(|p| p == w),
                "{what} in the audit record"
            );
        }
    }
    for prefix in ["nvx1v_", "nvx1a_", "nvx1c_"] {
        assert!(!body.contains(prefix), "{prefix} in the body");
        assert!(
            !payload.windows(6).any(|w| w == prefix.as_bytes()),
            "{prefix} in the record"
        );
    }
    // the status lists resume possible
    let (s, _, st) = rec(&h, 1000, &get(rp::RECOVERY_PATH, Some(&tok)));
    assert_eq!(s, 200, "{st}");
    let ops = json(&st)["operations"].as_array().unwrap().clone();
    let op = ops
        .iter()
        .find(|o| o["operation"] == "recovery.resume")
        .unwrap();
    assert_eq!(op["possible"], true, "{op}");
    assert!(op.get("reason").is_none(), "{op}");
    // naturally repeatable: a second resume writes its own record
    let (s, _, b2) = rec(&h, 1000, &resume_req(Some(&tok)));
    assert_eq!(s, 200, "{b2}");
    assert_eq!(resumed(&h).len(), 2);
}

/// DENY (WP-D1-18 task 5, SEAM-17 INV-MGT-07, SEAM-18 INV-TEL-02): on an activated card whose journal's audit reserve
/// is full, resume is refused 503 `MGT_LOCAL_PERSIST_FAILED` with a non-empty problem; no frame is written and no
/// reconcile asked. ALLOW on the same card once the reserve has room: 200, one record, a reconcile asked.
#[test]
fn recovery_resume_writes_nothing_and_asks_nothing_when_the_journal_cannot_persist() {
    let d = tmp("resume-full");
    let c = crate::devmode::tests::dev_card(&d.0.join("card"), true);
    let node = NodeId::from_bytes(crate::devmode::tests::NODE).unwrap();
    let (h, set) = resume_host(&d.0, c.dyn_journal(), node, Some(Arc::clone(&c.dev)));
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    c.journal.lock().unwrap().audit_full = true;
    let before = c.frames().len();
    let r = rec(&h, 1000, &resume_req(Some(&tok)));
    assert_refused("a full audit reserve", &r, "MGT_LOCAL_PERSIST_FAILED");
    assert_eq!(r.0, 503, "{}", r.2);
    assert_eq!(c.frames().len(), before, "a frame was written");
    assert!(!set.reconcile_is_owed(), "a reconcile was asked");
    // ALLOW: room again
    c.journal.lock().unwrap().audit_full = false;
    let (s, _, body) = rec(&h, 1000, &resume_req(Some(&tok)));
    assert_eq!(s, 200, "{body}");
    assert_eq!(c.frames().len(), before + 1);
    assert!(
        c.audit_kinds().contains(&MGT_RECOVERY_RESUMED),
        "no resume record"
    );
    assert!(set.reconcile_is_owed());
}

/// S0.18 review HIGH: a `0x8032` frame that does not decode leaves `GET /v1/readiness`'s builder refusing (no invented
/// count), but never turns a resume, whose record and reconcile are already done, into a refusal. ALLOW: 200, one
/// record, a reconcile asked, `providers` unavailable and the readiness count JSON `null` (the key present, the typed
/// decode `None`). DENY of an invented count: never 0 in the resume body, and the `GET /v1/readiness` builder gives
/// nothing on the same journal.
#[test]
fn recovery_resume_answers_after_its_record_when_an_installation_record_does_not_decode() {
    let d = tmp("resume-corrupt-install");
    std::fs::create_dir_all(&d.0).unwrap();
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0.join("journal"), NODE_BYTES).unwrap(),
    ));
    let (h, set) = resume_host(
        &d.0,
        Arc::clone(&j),
        NodeId::from_bytes(NODE_BYTES).unwrap(),
        None,
    );
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    assert!(crate::mgmt::session::readiness_body(&h).is_some());
    j.lock()
        .unwrap()
        .append_batch(&[(
            nv_stx_config::installation_record::RECORD_TYPE,
            nv_stx_config::installation_record::PAYLOAD_VERSION,
            vec![0xFF],
        )])
        .unwrap();
    assert!(
        crate::mgmt::session::readiness_body(&h).is_none(),
        "GET /v1/readiness's builder invented a count over an undecodable record"
    );
    let before = resumed(&h).len();
    let (s, _, body) = rec(&h, 1000, &resume_req(Some(&tok)));
    assert_eq!(s, 200, "{body}");
    assert_eq!(resumed(&h).len(), before + 1, "exactly one resume record");
    assert!(set.reconcile_is_owed(), "no reconcile was asked");
    let v: RecoveryResumed = serde_json::from_str(&body).unwrap();
    assert!(
        matches!(v.providers, EvidenceSection::Unavailable { .. }),
        "{body}"
    );
    // the owner ruling of 13 November 2026: the unknown count is JSON null with the key present, never 0
    assert_eq!(v.readiness.installed_count, None);
    let raw: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        raw["readiness"].get("installed_count"),
        Some(&serde_json::Value::Null),
        "{body}"
    );
}
