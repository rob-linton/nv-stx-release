//! `POST /v1/recovery/providers` (WP-D1-18 slice 4, SEAM-17 §3.19 Reinstall provider row), end to end through
//! `recovery::socket::respond` on the slice 1b test bed ([`super::login_tests`]), over a packages store holding one
//! staged, production-verified provider release (as `mgmt::package::tests::installs` stages it) and a helper queue. A
//! fake helper drains the queue and snapshots the journal at the moment it takes each request, so the order "journal
//! batch, then helper request" is read from the journal the helper saw. Each DENY is paired with the ALLOW on the same
//! fixture, and each checks that no `0x8032` record, operation or audit frame was written and nothing was queued.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{
    Assurance, MemSessionStore, NodeLifetimes, PrincipalStanding, Restriction, Sessions,
};
use nv_stx_config::helper::{HelperAction, HelperRequest, HelperResult, Outcome};
use nv_stx_config::installation_record::{self as irec, InstallationState};
use nv_stx_config::staged_artifact::{
    self as staged_rec, Mode, PlatformFact, ProvenanceCode, SignatureCode, StagedArtifactRecord,
    StagedState,
};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::installation::{InstallationAccepted, PLUGIN_CHANGE_WARNING_CODE};
use nv_stx_mgmt_api::operation::{self as mop, OperationKind, Origin};
use nv_stx_mgmt_api::recovery::{self as rp, RECOVERY_PROVIDERS_PATH};
use nv_stx_telemetry::audit::kinds;
use nv_stx_telemetry::audit::proto::{AuditEvent, actor::Actor};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, NodeId, PackageUploadId, PrincipalId, RealmId};
use nv_stx_types::{ArtifactDigest, ArtifactKind};

use super::evidence_tests::{assert_refused, claimed_token};
use super::login_tests::{
    Kp, NODE_BYTES, challenge, get, host, json, mgmt, rec, session_req, set_policy, tmp, token,
};
use super::resume_tests::facts;
use crate::bootstrap_store::Journal;
use crate::journal::store::{AUDIT_RECORD, Store};
use crate::mgmt::local::{ClaimHost, Factor};
use crate::mgmt::package::{PackageHost, staged_manifest};

/// The staged provider release's manifest; its SHA-256 is the release's artifact digest.
const MANIFEST: &[u8] = br#"{"artifact_kind":"provider","name":"nv-stx-cp-023-admin"}"#;
const KEY: &str = "ik_recovery_providers_0001";

fn provider() -> ArtifactDigest {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, MANIFEST);
    ArtifactDigest(<[u8; 32]>::try_from(d.as_ref()).unwrap())
}

/// The v1 `InstallationCreate` body: the staged release on `cp-023`, from generation 0.
fn install_body() -> String {
    format!(
        r#"{{"release":{{"artifact_digest":"{}"}},"target_instance":"cp-023","expected_generation":"0","desired_state":"active"}}"#,
        provider()
    )
}

/// `POST /v1/recovery/providers` with `bearer` and `key` when given, and `body`.
fn providers_req(bearer: Option<&str>, key: Option<&str>, body: &str) -> Vec<u8> {
    let auth = bearer.map_or(String::new(), |t| format!("authorization: Bearer {t}\r\n"));
    let ik = key.map_or(String::new(), |k| format!("idempotency-key: {k}\r\n"));
    format!(
        "POST {RECOVERY_PROVIDERS_PATH} HTTP/1.1\r\nhost: localhost\r\n{auth}{ik}content-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Journals the production-verified provider release on `j` and writes its staged tree and kept manifest under
/// `d/packages/staged`, before the packages store opens.
fn stage(d: &Path, j: &Arc<Mutex<dyn Journal>>) {
    let rec = StagedArtifactRecord {
        artifact: provider().0,
        kind: ArtifactKind::Provider,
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
        verifier_version: "nv-stx-agent/test".to_owned(),
        staged_state: StagedState::Staged,
        upload_id: PackageUploadId::from_bytes([1; 16]).unwrap(),
        owner: PrincipalId::from_bytes([2; 16]).unwrap(),
        release_id: "fixture-0.3.0".to_owned(),
        removal: None,
    };
    j.lock()
        .unwrap()
        .append_batch(&[(
            staged_rec::RECORD_TYPE,
            rec.payload_version(),
            staged_rec::encode(&rec).unwrap(),
        )])
        .unwrap();
    let staged = d.join("packages/staged");
    fs::create_dir_all(staged.join(provider().to_string()).join("bin")).unwrap();
    staged_manifest::write(&staged, &provider(), MANIFEST, "t").unwrap();
}

/// A claim host over `j` for `node` with a packages store over the same journal (the release staged), queueing helper
/// requests into `d/hq` and reading results from `d/hr`. No provider set: nothing supervises the instance.
fn provider_host(
    d: &Path,
    j: Arc<Mutex<dyn Journal>>,
    node: NodeId,
    devmode: Option<Arc<crate::devmode::DevMode>>,
) -> Arc<ClaimHost> {
    stage(d, &j);
    let packages = d.join("packages");
    for dir in [&packages, &d.join("hq"), &d.join("hr")] {
        fs::create_dir_all(dir).unwrap();
    }
    let p = PackageHost::open(
        &packages,
        d.join("no-trust-policy.json"),
        facts(),
        1_762_400_000_000,
        Arc::clone(&j),
    )
    .unwrap()
    .with_helper(d.join("hq"), d.join("hr"), Duration::from_secs(10));
    let h = ClaimHost::open(j, node, 1_762_400_000_000)
        .unwrap()
        .0
        .with_devmode(devmode)
        .with_packages(Some(Arc::new(p)));
    Arc::new(h)
}

/// A host over a real store in `d`.
fn store_host(d: &Path) -> Arc<ClaimHost> {
    fs::create_dir_all(d).unwrap();
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), NODE_BYTES).unwrap(),
    ));
    provider_host(d, j, NodeId::from_bytes(NODE_BYTES).unwrap(), None)
}

/// The host journal's frames now.
fn frames(h: &Arc<ClaimHost>) -> Vec<Frame> {
    h.recovery.journal().lock().unwrap().frames().to_vec()
}

/// How many frames of `record_type` `f` holds.
fn count(f: &[Frame], record_type: u16) -> usize {
    f.iter().filter(|x| x.record_type == record_type).count()
}

/// The request files in the helper queue `d/hq`.
fn queued(d: &Path) -> Vec<String> {
    fs::read_dir(d.join("hq"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .collect()
}

/// The decoded audit event of frame `f`.
fn event(f: &Frame) -> AuditEvent {
    nv_stx_telemetry::audit::decode(&f.payload)
        .unwrap()
        .event()
        .clone()
}

/// The registry row's `audit_code` (the oracle for [`super::providers::ACTION_RECOVERY_PROVIDERS`]).
fn registry_audit_code() -> Option<u16> {
    nv_stx_mgmt_api::ROUTES
        .iter()
        .find(|r| r.path_template == RECOVERY_PROVIDERS_PATH)
        .and_then(|r| r.audit_code)
}

/// A helper request and the journal's frames when the fake helper took it.
type Taken = (HelperRequest, Vec<Frame>);

/// A fake helper: drains `d/hq`, snapshots the host journal's frames at the moment it takes each request, answers
/// `executed` (a `HelperResult` written through a rename, as the helper does) and keeps the requests, until dropped.
struct FakeHelper {
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<Taken>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FakeHelper {
    fn start(d: &Path, h: &Arc<ClaimHost>) -> Self {
        let (queue, results) = (d.join("hq"), d.join("hr"));
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (s, v, h) = (Arc::clone(&stop), Arc::clone(&seen), Arc::clone(h));
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                for e in fs::read_dir(&queue).unwrap().flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if !name.ends_with(".json") {
                        continue;
                    }
                    let req = HelperRequest::parse(&fs::read(e.path()).unwrap()).unwrap();
                    // what the journal held when the helper took the request
                    let at_sight = frames(&h);
                    fs::remove_file(e.path()).unwrap();
                    let res = HelperResult {
                        request_id: req.request_id,
                        outcome: Outcome::Executed,
                        code: None,
                        detail: "fake helper".to_owned(),
                        transient: false,
                    };
                    let tmp = results.join(format!(".{name}"));
                    fs::write(&tmp, res.to_json()).unwrap();
                    fs::rename(&tmp, results.join(&name)).unwrap();
                    v.lock().unwrap().push((req, at_sight));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        Self {
            stop,
            seen,
            thread: Some(thread),
        }
    }

    /// The requests taken, once at least `n` were (or after 10 s, whatever they are then).
    fn seen_after(&self, n: usize) -> Vec<Taken> {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while self.seen.lock().unwrap().len() < n && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for FakeHelper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The gate (CT-MGT-33 unit part). DENY, each with its registered status and a non-empty problem, and no `0x8032`
/// record, operation or audit frame written and nothing queued: no token (from uid 0 and from uid 1000), this node's
/// `nvx1a_` and another node's `nvx1v_` recovery token, 401 `AUZ_TOKEN_INVALID` on the recovery socket; the recovery
/// token on `agent.mgmt`, 401; a node session asking on `agent.mgmt`, 421 `MGT_AUTHORITY_MISMATCH`; this node's
/// recovery session without an `Idempotency-Key`, 400 `ERR_IDEMPOTENCY_KEY_REQUIRED`; a body over the row's 16 KiB,
/// 413. A host with no packages store answers 503 `ERR_DEPENDENCY_UNAVAILABLE`, never a success. ALLOW: this node's
/// recovery session with a key, 202, the batch journalled and the helper asked.
#[test]
fn recovery_providers_needs_this_nodes_recovery_session_and_a_key() {
    let d = tmp("providers-gate");
    let h = store_host(&d.0);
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
    let body = install_body();
    let before = frames(&h);
    let nothing_done = |case: &str| {
        let now = frames(&h);
        assert_eq!(now.len(), before.len(), "{case}: a frame was written");
        assert_eq!(count(&now, irec::RECORD_TYPE), 0, "{case}: a 0x8032 record");
        assert_eq!(count(&now, mop::RECORD_TYPE), 0, "{case}: an operation");
        assert!(
            queued(&d.0).is_empty(),
            "{case}: a helper request was queued"
        );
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
        let r = rec(&h, uid, &providers_req(bearer, Some(KEY), &body));
        assert_refused(case, &r, "AUZ_TOKEN_INVALID");
        assert!(r.1.contains("www-authenticate: Bearer"), "{case}");
        nothing_done(case);
    }
    let r = mgmt(&h, &providers_req(Some(&tok), Some(KEY), &body));
    assert_refused("the recovery token on agent.mgmt", &r, "AUZ_TOKEN_INVALID");
    nothing_done("the recovery token on agent.mgmt");
    let r = mgmt(&h, &providers_req(Some(&admin), Some(KEY), &body));
    assert_refused("a node session on agent.mgmt", &r, "MGT_AUTHORITY_MISMATCH");
    nothing_done("a node session on agent.mgmt");
    let r = rec(&h, 1000, &providers_req(Some(&tok), None, &body));
    assert_refused("no Idempotency-Key", &r, "ERR_IDEMPOTENCY_KEY_REQUIRED");
    nothing_done("no Idempotency-Key");
    let big = "x".repeat(16 * 1024 + 1);
    let r = rec(&h, 1000, &providers_req(Some(&tok), Some(KEY), &big));
    assert_eq!(r.0, 413, "{}", r.2);
    nothing_done("a body over the row's max_bytes");
    // no packages store: an error, never a silent success
    let bare_dir = tmp("providers-bare");
    let bare = host(&bare_dir.0);
    let b = Kp::new();
    set_policy(&bare, &[b.pk()], None);
    let bare_tok = token(&bare, 1000, &b);
    let r = rec(
        &bare,
        1000,
        &providers_req(Some(&bare_tok), Some(KEY), &body),
    );
    assert_refused("no packages store", &r, "ERR_DEPENDENCY_UNAVAILABLE");
    // ALLOW
    let helper = FakeHelper::start(&d.0, &h);
    let (s, _, out) = rec(&h, 1000, &providers_req(Some(&tok), Some(KEY), &body));
    assert_eq!(s, 202, "{out}");
    assert!(count(&frames(&h), irec::RECORD_TYPE) >= 1);
    assert_eq!(helper.seen_after(3).len(), 3);
}

/// ALLOW: this node's recovery session gets the system route's 202 `InstallationAccepted` (decoded strictly) with
/// `Location`, the operation's origin `recovery`, kind `plugin_installation`, and the plugin-change warning. One batch
/// journals the `0x8032` `activating{1}` record, the operation and its `ext.installation.activating` audit record, in
/// that order and on consecutive seqs; the audit record's action is 84 (the registry row's audit_code), its
/// `origin_flags` bit 1 (recovery-role), its actor the recovery principal and its target the installation. The helper
/// is asked only after: when it took each request, the journal already held that request's `0x8032` record at the
/// request's `journal_seq`, and the first request's record was the `activating` one of this installation, with its
/// operation and audit record. The run ends `active{1}` with `ext.installation.activated` (action 84, recovery origin).
/// The same key and body replay the first answer with `Idempotent-Replayed: true`, journalling and queuing nothing.
/// `GET /v1/recovery` lists the route possible.
#[test]
fn recovery_providers_journals_the_install_and_its_audit_before_the_helper() {
    let d = tmp("providers-allow");
    let h = store_host(&d.0);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let ch = challenge(&h, 1000, &a.key_id());
    let nonce = ch["challenge"].as_str().unwrap().to_owned();
    let sig = a.sign(ch["audience"].as_str().unwrap(), &nonce);
    let (s, _, b) = rec(&h, 1000, &session_req(&a.key_id(), &nonce, &sig));
    assert_eq!(s, 201, "{b}");
    let login = json(&b);
    let tok = login["recovery_token"].as_str().unwrap().to_owned();
    let principal = login["session"]["principal"]["principal_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let before = frames(&h).len();
    let helper = FakeHelper::start(&d.0, &h);
    let body = install_body();
    let (s, head, out) = rec(&h, 1000, &providers_req(Some(&tok), Some(KEY), &body));
    assert_eq!(s, 202, "{out}");
    assert!(head.contains("content-type: application/json"), "{head}");
    let v: InstallationAccepted = serde_json::from_str(&out).unwrap();
    let inst = v.installation_id;
    assert_eq!(v.operation.kind, OperationKind::PluginInstallation);
    assert_eq!(v.operation.origin, Origin::Recovery);
    assert_eq!(v.warnings.len(), 1);
    assert_eq!(v.warnings[0].code, PLUGIN_CHANGE_WARNING_CODE);
    let op_id = v.operation.id;
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("location: /v1/operations/{}", op_id.to_text())),
        "{head}"
    );
    assert!(!head.to_ascii_lowercase().contains("idempotent-replayed"));
    // the helper ran the whole installation: InstallRelease, ActivateGeneration, then the provider socket's Start
    let seen = helper.seen_after(3);
    let verbs: Vec<_> = seen.iter().map(|(r, _)| r.action.verb()).collect();
    assert_eq!(
        verbs,
        ["install_release", "activate_generation", "unit_control"]
    );
    // the batch: 0x8032 activating, the operation, the audit record, on consecutive seqs
    let all = frames(&h);
    let new = all.get(before..).unwrap();
    let batch: Vec<u16> = new.iter().take(3).map(|f| f.record_type).collect();
    assert_eq!(batch, [irec::RECORD_TYPE, mop::RECORD_TYPE, AUDIT_RECORD]);
    assert_eq!(new[1].seq, new[0].seq + 1);
    assert_eq!(new[2].seq, new[1].seq + 1);
    let activating = irec::decode(&new[0].payload, new[0].payload_version).unwrap();
    assert_eq!(activating.installation_id, inst);
    assert_eq!(activating.state, InstallationState::Activating);
    assert_eq!(activating.instance.as_str(), "cp-023");
    assert_eq!(activating.artifact, provider().0);
    assert_eq!(activating.generation, 1);
    let op = mop::decode_operation_record(&new[1].payload, new[1].payload_version).unwrap();
    assert_eq!(op.operation_id, op_id);
    assert_eq!(op.origin, Origin::Recovery);
    assert_eq!(op.initiated_by.to_text(), principal);
    assert_eq!(op.idempotency_key.as_deref(), Some(KEY));
    let ev = event(&new[2]);
    assert_eq!(ev.kind_code, kinds::EXT_INSTALLATION_ACTIVATING);
    assert_eq!(super::providers::ACTION_RECOVERY_PROVIDERS, 84);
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
        principal
    );
    assert_eq!(
        ev.target.as_ref().unwrap().resource_id,
        inst.as_bytes().to_vec()
    );
    // the helper was asked only after: each request's 0x8032 record was in the journal when the helper took it
    for (req, at_sight) in &seen {
        let bound = at_sight
            .iter()
            .find(|f| f.seq == req.journal_seq)
            .unwrap_or_else(|| {
                panic!(
                    "{}: no frame at journal_seq {} when the helper took it",
                    req.action.verb(),
                    req.journal_seq
                )
            });
        assert_eq!(
            bound.record_type,
            irec::RECORD_TYPE,
            "{}: journal_seq {} is not a 0x8032 record",
            req.action.verb(),
            req.journal_seq
        );
    }
    let (first, at_sight) = &seen[0];
    assert!(matches!(first.action, HelperAction::InstallRelease { .. }));
    assert_eq!(
        first.journal_seq, new[0].seq,
        "bound to the activating record"
    );
    for f in &new[..3] {
        assert!(
            at_sight.iter().any(|g| g.seq == f.seq),
            "frame {} (type {:#06x}) was not journalled before the helper took the first request",
            f.seq,
            f.record_type
        );
    }
    // the run's end: active{1}, ext.installation.activated with the same action and origin
    let records: Vec<_> = all
        .iter()
        .filter(|f| f.record_type == irec::RECORD_TYPE)
        .map(|f| irec::decode(&f.payload, f.payload_version).unwrap().state)
        .collect();
    assert_eq!(
        records,
        [InstallationState::Activating, InstallationState::Active]
    );
    let audit: Vec<_> = new
        .iter()
        .filter(|f| f.record_type == AUDIT_RECORD)
        .map(event)
        .collect();
    assert_eq!(
        audit.iter().map(|e| e.kind_code).collect::<Vec<_>>(),
        [
            kinds::EXT_INSTALLATION_ACTIVATING,
            kinds::EXT_INSTALLATION_ACTIVATED
        ]
    );
    for e in &audit {
        assert_eq!(e.action, 84);
        assert_eq!(e.origin_flags, super::login::ORIGIN_RECOVERY_ROLE);
    }
    // the replay: the first answer, nothing journalled or queued
    let journalled = frames(&h).len();
    let (s, head, again) = rec(&h, 1000, &providers_req(Some(&tok), Some(KEY), &body));
    assert_eq!((s, again.as_str()), (202, out.as_str()));
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true"),
        "{head}"
    );
    assert_eq!(frames(&h).len(), journalled);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        helper.seen.lock().unwrap().len(),
        3,
        "the replay asked the helper"
    );
    assert!(queued(&d.0).is_empty(), "the replay queued a request");
    // the status lists the route possible
    let (s, _, st) = rec(&h, 1000, &get(rp::RECOVERY_PATH, Some(&tok)));
    assert_eq!(s, 200, "{st}");
    let ops = json(&st)["operations"].as_array().unwrap().clone();
    let row = ops
        .iter()
        .find(|o| o["operation"] == "recovery.providers.create")
        .unwrap();
    assert_eq!(row["possible"], true, "{row}");
    assert!(row.get("reason").is_none(), "{row}");
    // no recovery secret reached the journal through this route's records
    for f in new {
        for prefix in ["nvx1v_", "nvx1a_"] {
            assert!(
                !f.payload.windows(6).any(|w| w == prefix.as_bytes()),
                "{prefix} in a journal record"
            );
        }
    }
    drop(helper);
}

/// DENY (WP-D1-18 task 5, SEAM-17 INV-MGT-07, SEAM-18 INV-TEL-02): on an activated card whose journal's audit reserve
/// is full, the reinstall is refused 503 `TEL_AUDIT_RESERVE_FULL` (the system route's code for it) with a non-empty
/// problem; no frame is written (no `0x8032` record, operation or audit record) and no helper request is queued. ALLOW
/// on the same card once the reserve has room: 202, the batch journalled, then the helper asked.
#[test]
fn recovery_providers_writes_and_queues_nothing_when_the_journal_cannot_persist() {
    let d = tmp("providers-full");
    let c = crate::devmode::tests::dev_card(&d.0.join("card"), true);
    let node = NodeId::from_bytes(crate::devmode::tests::NODE).unwrap();
    let h = provider_host(&d.0, c.dyn_journal(), node, Some(Arc::clone(&c.dev)));
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    let body = install_body();
    c.journal.lock().unwrap().audit_full = true;
    let before = c.frames().len();
    let r = rec(&h, 1000, &providers_req(Some(&tok), Some(KEY), &body));
    assert_refused("a full audit reserve", &r, "TEL_AUDIT_RESERVE_FULL");
    assert_eq!(r.0, 503, "{}", r.2);
    let now = c.frames();
    assert_eq!(now.len(), before, "a frame was written");
    assert_eq!(count(&now, irec::RECORD_TYPE), 0, "a 0x8032 record");
    assert_eq!(count(&now, mop::RECORD_TYPE), 0, "an operation");
    // the worker would queue at once; give it the time it would need, then look
    std::thread::sleep(Duration::from_millis(200));
    assert!(queued(&d.0).is_empty(), "a helper request was queued");
    // ALLOW: room again
    c.journal.lock().unwrap().audit_full = false;
    let helper = FakeHelper::start(&d.0, &h);
    let (s, _, out) = rec(&h, 1000, &providers_req(Some(&tok), Some(KEY), &body));
    assert_eq!(s, 202, "{out}");
    let seen = helper.seen_after(3);
    assert_eq!(seen.len(), 3);
    let (first, at_sight) = &seen[0];
    let bound = at_sight
        .iter()
        .find(|f| f.seq == first.journal_seq)
        .expect("the first request's record was journalled before the helper took it");
    assert_eq!(bound.record_type, irec::RECORD_TYPE);
    assert!(
        c.audit_kinds()
            .contains(&kinds::EXT_INSTALLATION_ACTIVATING)
    );
}
