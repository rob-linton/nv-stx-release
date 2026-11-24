//! WP-D0-07 S1.7 PR-2: `POST /v1/system/plugin-installations` (`crate::mgmt::installations`) over a real packages
//! store and host journal, with a fake helper thread that drains the test's queue and writes the results the real
//! helper would (`HelperResult::to_json`). A restart is a new host over the same directory.

use std::sync::atomic::AtomicBool;
use std::time::Duration;

use nv_stx_config::helper::{HelperAction, HelperRequest, HelperResult, Outcome};
use nv_stx_config::installation_record::{self as irec, InstallationRecord, InstallationState};
use nv_stx_mgmt_api::installation::{
    INSTALLATIONS_PATH, PLUGIN_CHANGE_WARNING_CODE, PLUGIN_CHANGE_WARNING_TEXT,
};
use nv_stx_telemetry::audit::kinds;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::InstallationId;

use super::*;

const PROVIDER_MANIFEST: &[u8] = br#"{"artifact_kind":"provider","name":"nv-stx-cp-023-admin"}"#;
const PLUGIN_MANIFEST: &[u8] = br#"{"artifact_kind":"plugin","name":"p"}"#;
const KEY: &str = "ik_install_create_0001";

fn provider() -> ArtifactDigest {
    ArtifactDigest(sha256(PROVIDER_MANIFEST))
}

fn plugin() -> ArtifactDigest {
    ArtifactDigest(sha256(PLUGIN_MANIFEST))
}

/// Journals a production-verified `provider` and `plugin` release and their staged trees under `d`.
fn stage(d: &Path) {
    stage_releases(
        d,
        &[
            (ArtifactKind::Provider, PROVIDER_MANIFEST, "0.3.0"),
            (ArtifactKind::Plugin, PLUGIN_MANIFEST, "0.3.0"),
        ],
    );
}

/// Journals one more production-verified `provider` release of package `name` at `version` (its digest the SHA-256
/// of `manifest`) and its staged tree under `d`, before the test's host opens; returns its digest.
fn stage_provider(d: &Path, manifest: &[u8], name: &str, version: &str) -> ArtifactDigest {
    stage_named(d, &[(ArtifactKind::Provider, manifest, version)], name);
    ArtifactDigest(sha256(manifest))
}

/// [`stage`]'s body: each `(kind, manifest, version)` of package `nv-stx-fixture`.
fn stage_releases(d: &Path, releases: &[(ArtifactKind, &[u8], &str)]) {
    stage_named(d, releases, "nv-stx-fixture");
}

fn stage_named(d: &Path, releases: &[(ArtifactKind, &[u8], &str)], name: &str) {
    let h = host(d, card_facts());
    let p = h.packages.as_ref().unwrap();
    let mut journal = p.journal.lock().unwrap();
    for (kind, manifest, version) in releases {
        let rec = StagedArtifactRecord {
            artifact: sha256(manifest),
            kind: *kind,
            name: name.to_owned(),
            version: (*version).to_owned(),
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
            release_id: format!("fixture-{version}"),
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
    for (_, m, _) in releases {
        let digest = ArtifactDigest(sha256(m));
        let staged_dir = d.join("packages/staged");
        fs::create_dir_all(staged_dir.join(digest.to_string()).join("bin")).unwrap();
        staged_manifest::write(&staged_dir, &digest, m, "t").unwrap();
    }
}

/// A claim host over `d` whose installations queue into `d/hq` and read results from `d/hr`, waiting `wait`.
fn install_host(d: &Path, wait: Duration) -> Arc<ClaimHost> {
    install_host_probed(d, wait, None)
}

/// [`install_host`], with `probe` as the helper start check (S4.22; `None`: nothing is asked, as for every test queue).
fn install_host_probed(
    d: &Path,
    wait: Duration,
    probe: Option<crate::mgmt::package::HelperStartProbe>,
) -> Arc<ClaimHost> {
    let store = Arc::new(Mutex::new(
        Store::open_settled_with(&d.join("journal"), *node().as_bytes(), BUDGETS).unwrap(),
    ));
    let j: Arc<Mutex<dyn Journal>> = store;
    let trust = d.join("trust");
    fs::create_dir_all(&trust).unwrap();
    fs::write(trust.join("policy.json"), fixture("policy-fixture.json")).unwrap();
    let packages = d.join("packages");
    fs::create_dir_all(&packages).unwrap();
    fs::create_dir_all(d.join("hq")).unwrap();
    fs::create_dir_all(d.join("hr")).unwrap();
    let p = PackageHost::open(
        &packages,
        trust.join("policy.json"),
        card_facts(),
        NOW_MS,
        Arc::clone(&j),
    )
    .unwrap()
    .with_helper(d.join("hq"), d.join("hr"), wait)
    // the restart reconciliation reads `d/installations/<instance>/` (a bed's layout, owned by the test's uid)
    .with_release_layout(ReleaseLayout {
        root: d.to_path_buf(),
        state: &[],
        owner: std::os::unix::fs::MetadataExt::uid(&fs::metadata(d).unwrap()),
    });
    let p = match probe {
        Some(f) => p.with_helper_start(f),
        None => p,
    };
    let h = ClaimHost::open(j, node(), 1_762_400_000_000).unwrap().0;
    Arc::new(h.with_packages(Some(Arc::new(p))))
}

/// The fake helper: drains `d/hq`, answers each request with `answer`'s outcome and code (a `HelperResult` written
/// through a rename, as the helper does) and keeps the requests it took, until dropped.
struct FakeHelper {
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<HelperRequest>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

type Answerer = fn(&HelperRequest) -> (Outcome, Option<&'static str>);

/// An [`Answerer`] that also says whether a refusal is transient (the helper's exit-70 refusals: an I/O error, a
/// journal tail still being written), as the real helper marks it in its result (`HelperResult::transient`).
type MarkedAnswerer = fn(&HelperRequest) -> (Outcome, Option<&'static str>, bool);

impl FakeHelper {
    /// Every refusal `answer` gives is settled (not transient), as most of the helper's are.
    fn start(d: &Path, answer: Answerer) -> Self {
        Self::spawn(d, move |r: &HelperRequest| {
            let (outcome, code) = answer(r);
            (outcome, code, false)
        })
    }

    /// Refusals carry `answer`'s transient mark.
    fn start_marked(d: &Path, answer: MarkedAnswerer) -> Self {
        Self::spawn(d, answer)
    }

    fn spawn(
        d: &Path,
        answer: impl Fn(&HelperRequest) -> (Outcome, Option<&'static str>, bool) + Send + 'static,
    ) -> Self {
        Self::start_detailed(d, move |r: &HelperRequest| {
            let (outcome, code, transient) = answer(r);
            (outcome, code, transient, "fake helper".to_owned())
        })
    }

    /// Each result carries `answer`'s detail too (TPR first install: an activation's enable status).
    fn start_detailed(
        d: &Path,
        answer: impl Fn(&HelperRequest) -> (Outcome, Option<&'static str>, bool, String)
        + Send
        + 'static,
    ) -> Self {
        let (queue, results) = (d.join("hq"), d.join("hr"));
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (s, v) = (Arc::clone(&stop), Arc::clone(&seen));
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                for e in fs::read_dir(&queue).unwrap().flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if !name.ends_with(".json") {
                        continue;
                    }
                    let req = HelperRequest::parse(&fs::read(e.path()).unwrap()).unwrap();
                    assert_eq!(name, req.file_name());
                    fs::remove_file(e.path()).unwrap();
                    let (outcome, code, transient, detail) = answer(&req);
                    let res = HelperResult {
                        request_id: req.request_id,
                        outcome,
                        code: code.map(str::to_owned),
                        detail,
                        transient,
                    };
                    let tmp = results.join(format!(".{name}"));
                    fs::write(&tmp, res.to_json()).unwrap();
                    fs::rename(&tmp, results.join(&name)).unwrap();
                    v.lock().unwrap().push(req);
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

    fn verbs(&self) -> Vec<&'static str> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.action.verb())
            .collect()
    }

    /// The verbs once at least `n` requests were taken (or after 10 s, whatever they are then): an installation's
    /// `UnitControl` start is queued after its operation settles (S2.2 task 5d-b-1).
    fn verbs_after(&self, n: usize) -> Vec<&'static str> {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while self.seen.lock().unwrap().len() < n && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.verbs()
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

fn executes(_: &HelperRequest) -> (Outcome, Option<&'static str>) {
    (Outcome::Executed, None)
}

fn body(digest: &ArtifactDigest, instance: &str, expected: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "release": {"artifact_digest": digest.to_string()},
        "target_instance": instance,
        "expected_generation": expected,
        "desired_state": "active",
    }))
    .unwrap()
}

/// The plugin form of the create body (S2.7 3e B1): no `target_instance`.
fn plugin_body(digest: &ArtifactDigest, expected: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "release": {"artifact_digest": digest.to_string()},
        "expected_generation": expected,
        "desired_state": "active",
    }))
    .unwrap()
}

fn create(h: &Arc<ClaimHost>, token: &str, key: &str, body: &[u8]) -> (u16, String, String) {
    ask(
        h,
        request(
            "POST",
            INSTALLATIONS_PATH,
            Some(token),
            &format!("idempotency-key: {key}\r\n"),
            body,
        ),
    )
}

/// The journal's `0x8032` records, in order (a record naming a provider this core does not host, which only the
/// field row 43r3 tests journal, is left out, as the store leaves it out; any other refusal panics).
fn installs(h: &Arc<ClaimHost>) -> Vec<InstallationRecord> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == irec::RECORD_TYPE)
        .filter_map(
            |f| match irec::decode_classified(&f.payload, f.payload_version).unwrap() {
                irec::Decoded::Known(r) => Some(r),
                irec::Decoded::UnknownInstance(_) => None,
            },
        )
        .collect()
}

/// The record of installation `[id; 16]` on `cp-023` in `state` at `generation` of `artifact`, desired enabled, with no
/// floor, removal or reason.
fn cp023_record(
    id: u8,
    state: InstallationState,
    generation: u64,
    artifact: &ArtifactDigest,
) -> InstallationRecord {
    InstallationRecord {
        installation_id: InstallationId::from_bytes([id; 16]).unwrap(),
        instance: irec::Instance::Hosted("cp-023".parse().unwrap()),
        artifact: artifact.0,
        generation,
        state,
        dep_code: None,
        floor: None,
        desired: irec::DesiredState::Enabled,
        removal: None,
        reason: None,
    }
}

/// Field row 43r3: `rec` (a `cp-023` record) as a newer core journals it for `nvi-99`, a provider this core does not
/// host: written by encoding `rec` and renaming the one tstr of the same length, so no codec of this build produces it.
fn unknown_record_payload(rec: &InstallationRecord) -> Vec<u8> {
    let known = irec::encode(rec).unwrap();
    let (from, to) = (b"\x66cp-023", b"\x66nvi-99");
    let at: Vec<usize> = known
        .windows(from.len())
        .enumerate()
        .filter(|(_, w)| *w == &from[..])
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at.len(), 1, "one instance tstr");
    let mut out = known;
    out.splice(at[0]..at[0] + to.len(), to.iter().copied());
    assert_eq!(
        irec::decode(&out, rec.payload_version()),
        Err(irec::RecordError::UnknownInstance)
    );
    out
}

/// Appends the [`unknown_record_payload`]s of the [`cp023_record`]s `(id, state, generation)` of `artifact` to `h`'s
/// journal, one batch.
fn journal_unknown(
    h: &Arc<ClaimHost>,
    artifact: &ArtifactDigest,
    recs: &[(u8, InstallationState, u64)],
) {
    let recs: Vec<_> = recs
        .iter()
        .map(|(id, state, generation)| cp023_record(*id, *state, *generation, artifact))
        .collect();
    journal_unknown_records(h, &recs);
}

/// Appends the [`unknown_record_payload`]s of `recs` (`cp-023` records journalled for `nvi-99`) to `h`'s journal, one
/// batch.
fn journal_unknown_records(h: &Arc<ClaimHost>, recs: &[InstallationRecord]) {
    let batch: Vec<_> = recs
        .iter()
        .map(|r| {
            (
                irec::RECORD_TYPE,
                r.payload_version(),
                unknown_record_payload(r),
            )
        })
        .collect();
    h.packages
        .as_ref()
        .unwrap()
        .journal
        .lock()
        .unwrap()
        .append_batch(&batch)
        .unwrap();
}

/// The `ext.installation.*` audit records' (kind, details code), in order.
fn install_audits(h: &Arc<ClaimHost>) -> Vec<(u32, String)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(
                    Details::ExtInstallationActivating(c)
                    | Details::ExtInstallationActivated(c)
                    | Details::ExtInstallationFailed(c),
                ) => {
                    // the registry row's audit_code (73; 25 was the console's administrators.role_change)
                    assert_eq!(e.action, 73);
                    assert_eq!(c.instance, "cp-023");
                    assert_eq!(c.artifact, provider().0.to_vec());
                    Some((e.kind_code, c.code.clone()))
                }
                _ => None,
            }
        })
        .collect()
}

/// The reconcile `id` an unknown outcome of a request under `key` must carry, derived here from SEAM-20 §3.22's
/// formula (the first 8 bytes of SHA-256 over `"nv-stx/idem-key/v1"`, 0x00 and the key; lowercase hex), not through
/// the agent's helper, so a wrong domain, separator, truncation or key in the route reads as a mismatch.
fn key_fp_hex(key: &str) -> String {
    let mut input = b"nv-stx/idem-key/v1\0".to_vec();
    input.extend_from_slice(key.as_bytes());
    sha256(&input)[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Runs `f` with every journal append's `fdatasync` failing (the batch lands whole, unacknowledged), then clears the
/// fault, even when `f` panics.
fn with_sync_failing<T>(f: impl FnOnce() -> T) -> T {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            failpoint::inject(None);
        }
    }
    let _clear = Clear;
    failpoint::inject(Some(failpoint::Fault::AppendSyncFails));
    f()
}

/// SEAM-20 INV-ERR-13, nv-stx's ruling (c): the answer `(status, body)` of a mutation whose batch's `fdatasync` failed
/// is a rendered problem `ERR_OUTCOME_UNKNOWN` (kind `outcome_unknown`, effect `unknown`, retry `reconcile`) whose
/// `reconcile` is `{kind: idempotency, id: <key's fingerprint>}`; the key itself is not in it; and the document passes
/// `Problem::check`, the rule that refused the reference-less one (no bytes, a closed connection).
fn assert_outcome_unknown(status: u16, body: &str, key: &str) {
    let v = json(body);
    assert_eq!(v["detail_code"], "ERR_OUTCOME_UNKNOWN", "{status} {body}");
    assert_eq!(v["code"], "outcome_unknown", "{body}");
    assert_eq!(v["effect"], "unknown", "{body}");
    assert_eq!(v["retry"]["class"], "reconcile", "{body}");
    assert_eq!(v["reconcile"]["kind"], "idempotency", "{body}");
    assert_eq!(v["reconcile"]["id"], key_fp_hex(key).as_str(), "{body}");
    assert!(
        !body.contains(key),
        "the key itself is never rendered: {body}"
    );
    assert_eq!(v["status"], status, "{body}");
    assert_eq!(status, 500, "{body}");
    let p: nv_stx_errors::map::problem::Problem = serde_json::from_str(body).unwrap();
    assert_eq!(p.check(), Ok(()), "{body}");
}

/// SEAM-20 INV-ERR-13, nv-stx's ruling (c), on the create: the activating batch (record, operation, audit) lands whole
/// and its `fdatasync` fails. DENY: no 202 and no definite failure; the answer is the outcome-unknown problem with the
/// key's fingerprint as its reconcile reference (it used to render nothing). ALLOW, the reconcile (SEAM-18 R31): after a
/// restart the same key replays the 202 of the batch that did land, with its installation ID, and journals nothing: one
/// `activating` record and one `ext.installation.activating` event.
#[test]
fn a_create_whose_fdatasync_fails_is_outcome_unknown_and_its_key_reconciles_it() {
    let d = tmp("install-sync-unknown");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let b = body(&provider(), "cp-023", "0");
    let (s, _, r) = with_sync_failing(|| create(&h, &admin, KEY, &b));
    assert_outcome_unknown(s, &r, KEY);
    drop(h);

    // the restart: no helper answers, so the restart reconciliation decides nothing
    let h = install_host(&d.0, Duration::from_millis(200));
    let admin = login(&h);
    let landed = installs(&h);
    assert_eq!(landed.len(), 1, "the unacknowledged batch is on disk");
    assert_eq!(landed[0].state, InstallationState::Activating);
    let journalled = journal_frames(&h).len();
    let (s, head, r) = create(&h, &admin, KEY, &b);
    assert_eq!(s, 202, "{r}");
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true"),
        "{head}"
    );
    assert_eq!(
        json(&r)["installation_id"],
        landed[0].installation_id.to_text().as_str()
    );
    assert_eq!(
        journal_frames(&h).len(),
        journalled,
        "the replay journals nothing"
    );
    assert_eq!(installs(&h).len(), 1);
    assert_eq!(
        install_audits(&h),
        [(kinds::EXT_INSTALLATION_ACTIVATING, String::new())]
    );
}

/// The install records' `action` is the compiled registry row's `audit_code` (SEAM-17 §3.2), never a second copy:
/// the row moved from 25, which the console's `administrators.role_change` holds, to 73.
#[test]
fn the_install_action_is_the_registry_rows_audit_code() {
    let row = nv_stx_mgmt_api::ROUTES
        .iter()
        .find(|r| r.operation.0 == "system.plugin_installations.create")
        .expect("the plugin-installation row");
    assert_eq!(
        row.audit_code.map(u32::from),
        Some(crate::mgmt::installations::ACTION_PLUGIN_INSTALLATION)
    );
    assert_eq!(crate::mgmt::installations::ACTION_PLUGIN_INSTALLATION, 73);
}

/// The operation `id` once it has left `running` (or after 10 s, whatever it is then).
fn settled_op(h: &Arc<ClaimHost>, id: &str) -> OperationRecord {
    let p = h.packages.as_ref().unwrap();
    let id = OperationId::parse_text(id).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let rec = p.operation(node_principal(), true, &id).unwrap().unwrap();
        if rec.state != OperationState::Running || std::time::Instant::now() >= deadline {
            return rec;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn node_principal() -> PrincipalId {
    PrincipalId::from_bytes([0x77; 16]).unwrap()
}

fn queued(d: &Path) -> usize {
    fs::read_dir(d.join("hq")).unwrap().count()
}

/// `respond` on a listener of cluster authority.
fn ask_cluster(h: &Arc<ClaimHost>, req: Vec<u8>) -> (u16, String) {
    let h = Arc::clone(h);
    rt().block_on(async move {
        let (mut client, mut server) = tokio::io::duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            session::respond(
                &mut server,
                vec![4, 192, 0, 2, 7],
                &h,
                session::Authority::Cluster,
            )
            .await;
        });
        client.write_all(&req).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap();
        let text = String::from_utf8(out).unwrap();
        let (_, b) = text.split_once("\r\n\r\n").unwrap();
        (text[9..12].parse().unwrap(), b.to_owned())
    })
}

/// SEAM-14 INV-AUZ-13, SEAM-17 node authority. DENY: no session is the 401; the claim's restricted session (not an
/// unrestricted node.admin) is 403 `AUZ_DENIED`; the cluster listener is 503 `AUZ_DEPENDENCY_UNAVAILABLE` even with
/// the administrator's token. Each journals no `0x8032` record and queues nothing. ALLOW: the administrator's session
/// is 202, the installation is journalled `activating` and then `active`.
#[test]
fn installs_need_an_unrestricted_node_admin_on_the_node_listener() {
    let d = tmp("install-authz");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (restricted, admin) = tokens(&h);
    let b = body(&provider(), "cp-023", "0");
    let (s, _, r) = ask(
        &h,
        request(
            "POST",
            INSTALLATIONS_PATH,
            None,
            &format!("idempotency-key: {KEY}\r\n"),
            &b,
        ),
    );
    assert_eq!((s, detail(&r)), (401, "AUZ_TOKEN_INVALID".to_owned()));
    let (s, _, r) = create(&h, &restricted, KEY, &b);
    assert_eq!((s, detail(&r)), (403, "AUZ_DENIED".to_owned()));
    let (s, r) = ask_cluster(
        &h,
        request(
            "POST",
            INSTALLATIONS_PATH,
            Some(&admin),
            &format!("idempotency-key: {KEY}\r\n"),
            &b,
        ),
    );
    assert_eq!(
        (s, detail(&r)),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned())
    );
    assert!(installs(&h).is_empty());
    assert_eq!(queued(&d.0), 0);
    // ALLOW
    let helper = FakeHelper::start(&d.0, executes);
    let (s, _, r) = create(&h, &admin, KEY, &b);
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    drop(helper);
    let states: Vec<_> = installs(&h).iter().map(|r| r.state).collect();
    assert_eq!(
        states,
        [InstallationState::Activating, InstallationState::Active]
    );
}

/// SEAM-20 §3.17 and the mint ruling's condition 3. DENY: no Idempotency-Key is refused before anything is read or
/// journalled; the same key with another body is `ERR_IDEMPOTENCY_KEY_REUSED`. ALLOW: the same key and body replays
/// the first 202 byte for byte (`idempotent-replayed`), with the same installation and operation IDs and no second
/// `0x8032` record, both before and after a restart (the key is journalled with the operation).
#[test]
fn the_idempotency_key_is_required_and_a_replay_never_mints_again() {
    let d = tmp("install-idem");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let b = body(&provider(), "cp-023", "0");
    let (s, _, r) = ask(
        &h,
        request("POST", INSTALLATIONS_PATH, Some(&admin), "", &b),
    );
    assert_eq!(
        (s, detail(&r)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    assert!(installs(&h).is_empty());
    let helper = FakeHelper::start(&d.0, executes);
    let (s, head, first) = create(&h, &admin, KEY, &b);
    assert_eq!(s, 202, "{first}");
    assert!(!head.to_ascii_lowercase().contains("idempotent-replayed"));
    let v = json(&first);
    let (inst, op) = (
        v["installation_id"].as_str().unwrap().to_owned(),
        v["operation"]["id"].as_str().unwrap().to_owned(),
    );
    assert!(inst.starts_with("in_"), "{inst}");
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("location: /v1/operations/{op}")),
        "{head}"
    );
    assert_eq!(v["operation"]["kind"], "plugin_installation");
    assert_eq!(
        v["operation"]["target"]["href"],
        format!("{INSTALLATIONS_PATH}/{inst}")
    );
    assert_eq!(v["warnings"][0]["code"], PLUGIN_CHANGE_WARNING_CODE);
    assert_eq!(v["warnings"][0]["text"], PLUGIN_CHANGE_WARNING_TEXT);
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    // the replay, after the installation settled: the first answer, nothing new journalled or queued
    let journalled = journal_frames(&h).len();
    let (s, head, again) = create(&h, &admin, KEY, &b);
    assert_eq!((s, again.as_str()), (202, first.as_str()));
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true")
    );
    assert_eq!(journal_frames(&h).len(), journalled);
    // DENY: the same key with another body (another generation, another instance, another artifact in the plugin form)
    for other in [
        body(&provider(), "cp-023", "1"),
        body(&provider(), "cp-020", "0"),
        plugin_body(&plugin(), "0"),
    ] {
        let (s, _, r) = create(&h, &admin, KEY, &other);
        assert_eq!(detail(&r), "ERR_IDEMPOTENCY_KEY_REUSED", "{s} {r}");
    }
    assert_eq!(journal_frames(&h).len(), journalled);
    assert_eq!(
        helper.verbs_after(3),
        ["install_release", "activate_generation", "unit_control"]
    );
    drop(helper);
    // ALLOW across a restart: the journalled key replays the same installation ID
    drop(h);
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let (s, _, after) = create(&h, &admin, KEY, &b);
    assert_eq!((s, after.as_str()), (202, first.as_str()));
    let ids: Vec<_> = installs(&h).iter().map(|r| r.installation_id).collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.iter().all(|i| i.to_text() == inst));
}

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

/// SEAM-19 §3.17 steps 1-4 end to end: `activating{1}` with its audit record, `InstallRelease`, then
/// `ActivateGeneration` from generation 0, then `active{1}` with its audit record and the operation succeeded. The
/// staged tree is still there. The next create from generation 1 mints a new installation ID and reaches
/// `active{2}`; a create that still expects 0 is then `DEP_GENERATION_CONFLICT` with nothing journalled or queued.
#[test]
fn an_install_journals_activating_then_active() {
    let d = tmp("install-active");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(json(&r)["operation"]["state"], "running");
    let rec = settled_op(&h, &op);
    assert_eq!(
        (rec.state, rec.error_detail_code),
        (OperationState::Succeeded, None)
    );
    let recs = installs(&h);
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].installation_id, recs[1].installation_id);
    for (r, state) in recs
        .iter()
        .zip([InstallationState::Activating, InstallationState::Active])
    {
        assert_eq!(
            (r.state, r.generation, r.instance.as_str(), r.artifact),
            (state, 1, "cp-023", provider().0)
        );
        assert_eq!(r.dep_code, None);
    }
    assert_eq!(
        install_audits(&h),
        [
            (kinds::EXT_INSTALLATION_ACTIVATING, String::new()),
            (kinds::EXT_INSTALLATION_ACTIVATED, String::new())
        ]
    );
    assert_eq!(
        helper.verbs_after(3),
        ["install_release", "activate_generation", "unit_control"]
    );
    {
        let seen = helper.seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert_eq!(
            seen[0].action,
            HelperAction::InstallRelease {
                artifact: provider()
            }
        );
        match &seen[1].action {
            HelperAction::ActivateGeneration {
                artifact,
                generation,
                ..
            } => assert_eq!((*artifact, *generation), (provider(), 0)),
            other => panic!("{other:?}"),
        }
        // both name the activating record that authorized them
        let seq = journal_frames(&h)
            .iter()
            .find(|f| f.record_type == irec::RECORD_TYPE)
            .unwrap()
            .seq;
        assert!(seen[..2].iter().all(|r| r.journal_seq == seq));
    }
    // the next generation's three requests are taken before any count below is read
    let asked_first = helper.verbs().len();
    assert!(
        d.0.join("packages/staged")
            .join(provider().to_string())
            .is_dir()
    );
    // the next generation: a fresh installation ID
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-023", "1"),
    );
    assert_eq!(s, 202, "{r}");
    let op2 = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op2).state, OperationState::Succeeded);
    let recs = installs(&h);
    assert_eq!(
        (recs[3].state, recs[3].generation),
        (InstallationState::Active, 2)
    );
    assert_ne!(recs[3].installation_id, recs[0].installation_id);
    assert_eq!(helper.verbs_after(asked_first + 3).len(), asked_first + 3);
    // DENY: a stale expected generation
    let (journalled, asked) = (journal_frames(&h).len(), helper.verbs().len());
    let (_, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0003",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(detail(&r), "DEP_GENERATION_CONFLICT", "{r}");
    assert_eq!(journal_frames(&h).len(), journalled);
    assert_eq!(helper.verbs().len(), asked);
}

/// `installed_count` of `GET /v1/readiness` and `GET /v1/system/nodes/{node_id}`, in that order.
fn installed_counts(h: &Arc<ClaimHost>, token: &str) -> (serde_json::Value, serde_json::Value) {
    let node_path = format!("/v1/system/nodes/{}", node().to_text());
    let [readiness, node_view] = ["/v1/readiness", node_path.as_str()].map(|path| {
        let (s, _, b) = ask(h, request("GET", path, Some(token), "", b""));
        assert_eq!(s, 200, "{path}: {b}");
        json(&b)["installed_count"].clone()
    });
    (readiness, node_view)
}

/// S0.18 (nv-stx): readiness and the node view report the node's real installed count (SEAM-17 §3.11 "installed
/// count"), read from the `0x8032` records, never the empty host's constant 0. The store with nothing installed is 0;
/// DENY: a failed installation is not installed (still 0); ALLOW: after an installation reaches `active` both read 1;
/// a second installation that replaces it on the same instance still reads 1 (an instance counts once).
#[test]
fn readiness_and_the_node_view_count_the_installed_providers() {
    let d = tmp("install-count");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    assert_eq!(installed_counts(&h, &admin), (0.into(), 0.into()));
    // DENY: the helper refuses the release, so the installation ends failed and nothing is installed
    let helper = FakeHelper::start(&d.0, refuses_install);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Failed);
    assert_eq!(installed_counts(&h, &admin), (0.into(), 0.into()));
    drop(helper);
    // ALLOW: the next create reaches active{1}
    let _helper = FakeHelper::start(&d.0, executes);
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(installed_counts(&h, &admin), (1.into(), 1.into()));
    // a replacing installation (active{2}, a fresh installation ID) leaves one installed instance
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0003",
        &body(&provider(), "cp-023", "1"),
    );
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    let recs = installs(&h);
    assert_eq!(
        recs.iter()
            .filter(|r| r.state == InstallationState::Active)
            .count(),
        2
    );
    assert_eq!(installed_counts(&h, &admin), (1.into(), 1.into()));
}

/// S2.2 task 5d-b-1. After `active` is journalled the agent queues exactly one `UnitControl Start` of
/// `nv-stx-provider@cp-023.socket`: `journal_seq` is the `active` record's seq (not the `activating` one the install
/// verbs carried), `expected_release` the installed artifact, no instance token, the installation's epoch. The run set
/// then adds CP-023's supervisor: its state leaves `not_installed` (here `unavailable`: no provider answers in the bed).
/// DENY: a failed installation queues no start and adds no supervisor.
#[test]
fn s22_5db1_after_active_a_start_is_queued_with_the_active_records_seq() {
    use crate::mgmt::providers::{ProviderSet, ProviderState, SupervisorConfig};
    use std::os::unix::fs::MetadataExt as _;
    let set_for = |d: &Path| {
        let (dir, uid) = (d.to_path_buf(), fs::metadata(d).unwrap().uid());
        Arc::new(ProviderSet::new(
            nv_stx_config::bootstrap::Providers::default(),
            Box::new(move |spec| SupervisorConfig::bed(&dir, uid, spec)),
        ))
    };
    let d = tmp("install-start");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let set = set_for(&d.0);
    h.packages.as_ref().unwrap().set_providers(Arc::clone(&set));
    assert!(h.packages.as_ref().unwrap().providers().is_some());
    assert_eq!(set.state("cp-023"), ProviderState::NotInstalled);
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(
        helper.verbs_after(3),
        ["install_release", "activate_generation", "unit_control"]
    );
    let seqs: Vec<(u64, InstallationState)> = journal_frames(&h)
        .iter()
        .filter(|f| f.record_type == irec::RECORD_TYPE)
        .map(|f| {
            (
                f.seq,
                irec::decode(&f.payload, f.payload_version).unwrap().state,
            )
        })
        .collect();
    let [
        (activating, InstallationState::Activating),
        (active, InstallationState::Active),
    ] = seqs[..]
    else {
        panic!("{seqs:?}");
    };
    {
        let seen = helper.seen.lock().unwrap();
        let start = &seen[2];
        assert_eq!(start.journal_seq, active);
        assert_ne!(start.journal_seq, activating);
        assert_eq!(
            start.expected_development_epoch,
            seen[0].expected_development_epoch
        );
        assert_eq!(start.node_id, seen[0].node_id);
        assert_ne!(start.request_id, seen[1].request_id);
        match &start.action {
            HelperAction::UnitControl {
                unit,
                op,
                expected_release,
                instance_token,
            } => {
                assert_eq!(unit.as_str(), "nv-stx-provider@cp-023.socket");
                assert_eq!(*op, nv_stx_config::helper::UnitOp::Start);
                assert_eq!(*expected_release, provider());
                assert_eq!(*instance_token, None);
            }
            other => panic!("{other:?}"),
        }
        // the request the helper reads is the wire form, with no entrypoint or path member
        let wire: serde_json::Value = serde_json::from_slice(&start.to_json()).unwrap();
        let mut keys: Vec<&str> = wire["action"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["expected_release", "op", "unit", "verb"]);
    }
    // the run set took the active record: CP-023 is supervised
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while set.state("cp-023") == ProviderState::NotInstalled && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(set.state("cp-023"), ProviderState::Unavailable);
    assert_eq!(set.state("cp-020"), ProviderState::NotInstalled);
    set.stop_all();
    drop(helper);

    // DENY: a refused install is failed{1}: no start is queued, no supervisor added
    let d = tmp("install-start-failed");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let set = set_for(&d.0);
    h.packages.as_ref().unwrap().set_providers(Arc::clone(&set));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, refuses_install);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Failed);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(helper.verbs(), ["install_release"]);
    assert_eq!(set.state("cp-023"), ProviderState::NotInstalled);
}

/// The `UnitControl` requests [`refuses_the_first_start`] has answered (only the test below uses it).
static STARTS_ANSWERED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Executes everything but the first `UnitControl`, which it refuses as the card's helper did (fsp01, 10 November
/// 2026: no `/usr/local/lib/systemd/system`): an I/O error on the unit directory, which the helper marks transient
/// (`queue::errno`, exit 70). A settled refusal fails the installation instead
/// ([`a_settled_start_refusal_fails_the_installation`]).
fn refuses_the_first_start(req: &HelperRequest) -> (Outcome, Option<&'static str>, bool) {
    match req.action {
        HelperAction::UnitControl { .. } if STARTS_ANSWERED.fetch_add(1, Ordering::SeqCst) == 0 => {
            (Outcome::Refused, Some("DEP_HELPER_REFUSED"), true)
        }
        _ => (Outcome::Executed, None, false),
    }
}

/// S2.2 task 5d-b-1 fix (fsp01, 10 November 2026: a refused Start was never re-issued). The helper refuses the
/// installation's `UnitControl Start`; the provider set, its supervisor finding no socket, re-issues it through the
/// same store, bound to the `active` record's seq with the installed artifact, and the second attempt executes. The
/// provider then listens (as systemd's socket start would make it) and the supervisor's session comes up: `running`.
/// Nothing more is re-issued once the socket is there.
#[test]
fn s22_5db1_a_refused_start_is_reissued_and_the_second_executes() {
    use crate::mgmt::providers::{ProviderSet, ProviderState, SupervisorConfig};
    use nv_stx_cp_023_admin::provider::{self as cp023, ProviderConfig};
    use std::os::unix::fs::MetadataExt as _;
    let d = tmp("install-restart");
    stage(&d.0);
    // the admitted release the supervisor derives before it dials (the helper's ActivateGeneration lays it out)
    crate::release::tests::lay_out(&d.0, &[]);
    fs::create_dir_all(d.0.join("run/providers/cp-023")).unwrap();
    let h = install_host(&d.0, Duration::from_secs(10));
    let p = h.packages.as_ref().unwrap();
    let uid = fs::metadata(&d.0).unwrap().uid();
    let dir = d.0.clone();
    let set = Arc::new(
        ProviderSet::new(
            nv_stx_config::bootstrap::Providers::default(),
            Box::new(move |spec| SupervisorConfig::bed(&dir, uid, spec)),
        )
        // the first re-issue is at once (none before); the interval keeps a third from racing the socket's bind below
        .with_restart_timing(Duration::from_secs(60), Duration::from_millis(20)),
    );
    p.set_providers(Arc::clone(&set));
    set.start_restarts(
        Arc::clone(&p.journal),
        crate::mgmt::installations::starter(p),
    );
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start_marked(&d.0, refuses_the_first_start);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    // the transiently refused start does not fail the installation: it is active
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(
        helper.verbs_after(4),
        [
            "install_release",
            "activate_generation",
            "unit_control",
            "unit_control"
        ]
    );
    let active = journal_frames(&h)
        .iter()
        .rev()
        .find(|f| {
            f.record_type == irec::RECORD_TYPE
                && irec::decode(&f.payload, f.payload_version).unwrap().state
                    == InstallationState::Active
        })
        .unwrap()
        .seq;
    {
        let seen = helper.seen.lock().unwrap();
        let (first, again) = (&seen[2], &seen[3]);
        assert_ne!(first.request_id, again.request_id);
        for start in [first, again] {
            assert_eq!(start.journal_seq, active);
            assert_eq!(start.node_id, seen[0].node_id);
            assert_eq!(
                start.expected_development_epoch,
                seen[0].expected_development_epoch
            );
            match &start.action {
                HelperAction::UnitControl {
                    unit,
                    op,
                    expected_release,
                    instance_token,
                } => {
                    assert_eq!(unit.as_str(), "nv-stx-provider@cp-023.socket");
                    assert_eq!(*op, nv_stx_config::helper::UnitOp::Start);
                    assert_eq!(*expected_release, provider());
                    assert_eq!(*instance_token, None);
                }
                other => panic!("{other:?}"),
            }
        }
    }
    // the start path: the socket now listens, and the supervisor's verified session comes up
    let listener =
        std::os::unix::net::UnixListener::bind(d.0.join("run/providers/cp-023/nvpv.sock")).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = Arc::clone(&stop);
    let release = crate::release::tests::D;
    let mut digest = [0u8; 32];
    for (i, b) in digest.iter_mut().enumerate() {
        *b = u8::from_str_radix(&release[2 * i..2 * i + 2], 16).unwrap();
    }
    let cfg = ProviderConfig {
        release_digest: digest,
        host_uid: uid,
        frontend: None,
    };
    let served = std::thread::spawn(move || cp023::serve_listener(&listener, &cfg, &s2));
    let deadline = std::time::Instant::now() + Duration::from_secs(40);
    while set.state("cp-023") != ProviderState::Running && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(set.state("cp-023"), ProviderState::Running);
    std::thread::sleep(Duration::from_millis(900));
    assert_eq!(
        helper.verbs().len(),
        4,
        "a start was re-issued with the socket up"
    );
    set.stop_all();
    stop.store(true, Ordering::SeqCst);
    let _ = std::os::unix::net::UnixStream::connect(d.0.join("run/providers/cp-023/nvpv.sock"));
    assert!(served.join().unwrap() >= 1);
    drop(helper);
}

/// Refuses every `UnitControl` as the card's helper did (fsp01, 21 November 2026): `DEP_HELPER_REFUSED`, settled
/// (no `transient` mark), "service account nvstx-cp023:nvstx-cp023 is not usable: service_user_missing".
fn refuses_start_settled(req: &HelperRequest) -> (Outcome, Option<&'static str>) {
    match req.action {
        HelperAction::UnitControl { .. } => (Outcome::Refused, Some("DEP_HELPER_REFUSED")),
        _ => (Outcome::Executed, None),
    }
}

/// The `0x8032` records once there are at least `n` (or after 10 s, whatever they are then): the start, and a
/// failure it settles, follow the create's operation.
fn installs_after(h: &Arc<ClaimHost>, n: usize) -> Vec<InstallationRecord> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while installs(h).len() < n && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    installs(h)
}

/// `GET …/{id}` and the list's item for `id`, as JSON.
fn view_and_item(
    h: &Arc<ClaimHost>,
    token: &str,
    id: &str,
) -> (serde_json::Value, serde_json::Value) {
    let (s, _, v) = updates::view(h, token, id);
    assert_eq!(s, 200, "{v}");
    let (s, _, l) = ask(h, request("GET", INSTALLATIONS_PATH, Some(token), "", b""));
    assert_eq!(s, 200, "{l}");
    let item = json(&l)["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["installation_id"] == id)
        .cloned()
        .unwrap_or_else(|| panic!("{l}"));
    (json(&v), item)
}

/// DENY (fsp01, 21 November 2026: cp-023's `active, current` installation whose provider could never run). The
/// helper executes `InstallRelease` and `ActivateGeneration` but settles the provider's `UnitControl Start` as
/// refused (`DEP_HELPER_REFUSED`, not transient). The installation must not read `active`: one batch journals
/// `failed{1}` with the helper's code after `active{1}` (same installation, generation and artifact) and its
/// `ext.installation.failed`; the view and the list read `failed` with that `dep_code`. The provider set does not
/// re-issue the Start (the failed record decides the instance), and the generation stays 1 (its link is on disk).
#[test]
fn a_settled_start_refusal_fails_the_installation() {
    let d = tmp("install-start-settled");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, refuses_start_settled);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let id = json(&r)["installation_id"].as_str().unwrap().to_owned();
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    // the activation itself succeeded; the start's refusal is the installation's state
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(
        helper.verbs_after(3),
        ["install_release", "activate_generation", "unit_control"]
    );
    let recs = installs_after(&h, 3);
    let got: Vec<_> = recs
        .iter()
        .map(|r| (r.state, r.generation, r.dep_code.as_deref(), r.artifact))
        .collect();
    assert_eq!(
        got,
        [
            (InstallationState::Activating, 1, None, provider().0),
            (InstallationState::Active, 1, None, provider().0),
            (
                InstallationState::Failed,
                1,
                Some("DEP_HELPER_REFUSED"),
                provider().0
            ),
        ]
    );
    assert!(recs.iter().all(|r| r.installation_id.to_text() == id));
    assert_eq!(
        install_audits(&h),
        [
            (kinds::EXT_INSTALLATION_ACTIVATING, String::new()),
            (kinds::EXT_INSTALLATION_ACTIVATED, String::new()),
            (
                kinds::EXT_INSTALLATION_FAILED,
                "DEP_HELPER_REFUSED".to_owned()
            ),
        ]
    );
    let (view, item) = view_and_item(&h, &admin, &id);
    for v in [&view, &item] {
        assert_eq!(v["state"], "failed", "{v}");
        assert_eq!(v["dep_code"], "DEP_HELPER_REFUSED", "{v}");
    }
    // nothing more is asked: the failed record ends the start
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(helper.verbs().len(), 3);
    // the generation stays 1: a create expecting 0 is a conflict
    let (_, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(detail(&r), "DEP_GENERATION_CONFLICT", "{r}");
    drop(helper);
}

/// ALLOW, the same flow with the helper executing the Start: the installation stays `active{1}` and current, with no
/// `dep_code` and no failed record or audit after the start.
#[test]
fn an_executed_start_leaves_the_installation_active() {
    let d = tmp("install-start-executed");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let id = json(&r)["installation_id"].as_str().unwrap().to_owned();
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(
        helper.verbs_after(3),
        ["install_release", "activate_generation", "unit_control"]
    );
    // as long as the DENY's failure takes to land, and longer
    std::thread::sleep(Duration::from_millis(300));
    let got: Vec<_> = installs(&h)
        .iter()
        .map(|r| (r.state, r.generation, r.dep_code.clone()))
        .collect();
    assert_eq!(
        got,
        [
            (InstallationState::Activating, 1, None),
            (InstallationState::Active, 1, None),
        ]
    );
    assert_eq!(
        install_audits(&h),
        [
            (kinds::EXT_INSTALLATION_ACTIVATING, String::new()),
            (kinds::EXT_INSTALLATION_ACTIVATED, String::new()),
        ]
    );
    let (view, item) = view_and_item(&h, &admin, &id);
    for v in [&view, &item] {
        assert_eq!(v["state"], "active", "{v}");
        assert_eq!(v["current"], true, "{v}");
        assert_eq!(v.get("dep_code"), None, "{v}");
    }
    drop(helper);
}

/// S2.2 task 5d-b, the reconcile-driven Stop over the real store and journal. CP-023 is installed and its socket
/// listens; a `revoked` record is then journalled (the record a revoke writes; this branch has no revoke writer yet, so
/// the test appends one the codec accepts) and the store reconciles. The provider set ends CP-023's supervision and
/// queues one helper `UnitControl Stop` of `nv-stx-provider@cp-023.socket`, bound to the revoked record's seq, with
/// the installed artifact, the node and the persisted epoch. Once executed it is not asked again for that record.
#[test]
fn s22_5db_a_revoked_installation_gets_a_helper_stop_bound_to_its_record() {
    use crate::mgmt::providers::{ProviderSet, ProviderState, SupervisorConfig};
    use std::os::unix::fs::MetadataExt as _;
    let d = tmp("install-stop");
    stage(&d.0);
    crate::release::tests::lay_out(&d.0, &[]);
    fs::create_dir_all(d.0.join("run/providers/cp-023")).unwrap();
    let h = install_host(&d.0, Duration::from_secs(10));
    let p = h.packages.as_ref().unwrap();
    let uid = fs::metadata(&d.0).unwrap().uid();
    let dir = d.0.clone();
    let set = Arc::new(
        ProviderSet::new(
            nv_stx_config::bootstrap::Providers::default(),
            Box::new(move |spec| SupervisorConfig::bed(&dir, uid, spec)),
        )
        .with_restart_timing(Duration::from_secs(60), Duration::from_millis(20)),
    );
    p.set_providers(Arc::clone(&set));
    set.set_stopper(crate::mgmt::installations::stopper(p));
    set.start_restarts(
        Arc::clone(&p.journal),
        crate::mgmt::installations::starter(p),
    );
    // the socket unit listens throughout, as the executed Start leaves it (so no Start is re-issued); with no record,
    // then an `activating` one, nothing is stopped
    let _live =
        std::os::unix::net::UnixListener::bind(d.0.join("run/providers/cp-023/nvpv.sock")).unwrap();
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(
        helper.verbs_after(3),
        ["install_release", "activate_generation", "unit_control"]
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while set.state("cp-023") == ProviderState::NotInstalled && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_ne!(set.state("cp-023"), ProviderState::NotInstalled);
    // revoked: the latest record of CP-023 no longer runs
    let mut revoked = installs(&h).last().unwrap().clone();
    assert_eq!(revoked.state, InstallationState::Active);
    revoked.state = InstallationState::Revoked;
    revoked.floor = Some(revoked.generation);
    p.journal
        .lock()
        .unwrap()
        .append_batch(&[(
            irec::RECORD_TYPE,
            irec::PAYLOAD_VERSION,
            irec::encode(&revoked).unwrap(),
        )])
        .unwrap();
    // the oracle is the journal's own frame, not the appender's answer
    let revoked_seq = journal_frames(&h)
        .iter()
        .rev()
        .find(|f| {
            f.record_type == irec::RECORD_TYPE
                && irec::decode(&f.payload, f.payload_version).unwrap().state
                    == InstallationState::Revoked
        })
        .unwrap()
        .seq;
    p.reconcile_providers();
    assert_eq!(set.state("cp-023"), ProviderState::NotInstalled);
    assert_eq!(
        helper.verbs_after(4),
        [
            "install_release",
            "activate_generation",
            "unit_control",
            "unit_control"
        ]
    );
    {
        let seen = helper.seen.lock().unwrap();
        let stop = &seen[3];
        assert_eq!(stop.journal_seq, revoked_seq);
        assert_eq!(stop.node_id, seen[0].node_id);
        assert_eq!(
            stop.expected_development_epoch,
            seen[0].expected_development_epoch
        );
        match &stop.action {
            HelperAction::UnitControl {
                unit,
                op,
                expected_release,
                instance_token,
            } => {
                assert_eq!(unit.as_str(), "nv-stx-provider@cp-023.socket");
                assert_eq!(*op, nv_stx_config::helper::UnitOp::Stop);
                assert_eq!(*expected_release, provider());
                assert_eq!(*instance_token, None);
            }
            other => panic!("{other:?}"),
        }
    }
    // executed: neither the ticker nor another reconcile asks again for the same record
    std::thread::sleep(Duration::from_millis(300));
    p.reconcile_providers();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(helper.verbs().len(), 4);
    set.stop_all();
    drop(helper);
}

fn refuses_install(req: &HelperRequest) -> (Outcome, Option<&'static str>) {
    match req.action {
        HelperAction::InstallRelease { .. } => {
            (Outcome::Refused, Some("DEP_ARTIFACT_DIGEST_MISMATCH"))
        }
        _ => (Outcome::Executed, None),
    }
}

/// A helper refusal is the installation's outcome: `failed{1}` with the helper's code, the operation failed with it,
/// the `ext.installation.failed` audit record carrying it, and no `ActivateGeneration` queued. SEAM-16 owner ruling:
/// a new create after the failure mints a fresh installation ID (an ID is never reused) and succeeds from generation
/// 0, since a failed activation did not advance it.
#[test]
fn a_helper_refusal_journals_failed_and_a_new_create_mints_a_fresh_id() {
    let d = tmp("install-refused");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, refuses_install);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let failed_id = json(&r)["installation_id"].as_str().unwrap().to_owned();
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    let rec = settled_op(&h, &op);
    assert_eq!(
        (rec.state, rec.error_detail_code.as_deref()),
        (OperationState::Failed, Some("DEP_ARTIFACT_DIGEST_MISMATCH"))
    );
    // the route reports it: the operation view names the code
    let (s, view) = op_get(&h, Some(&admin), &op);
    assert_eq!(s, 200, "{view}");
    assert_eq!(json(&view)["state"], "failed");
    assert_eq!(
        json(&view)["error"]["detail_code"],
        "DEP_ARTIFACT_DIGEST_MISMATCH"
    );
    let recs = installs(&h);
    assert_eq!(recs.len(), 2);
    assert_eq!(
        (
            recs[1].state,
            recs[1].generation,
            recs[1].dep_code.as_deref()
        ),
        (
            InstallationState::Failed,
            1,
            Some("DEP_ARTIFACT_DIGEST_MISMATCH")
        )
    );
    assert_eq!(
        install_audits(&h),
        [
            (kinds::EXT_INSTALLATION_ACTIVATING, String::new()),
            (
                kinds::EXT_INSTALLATION_FAILED,
                "DEP_ARTIFACT_DIGEST_MISMATCH".to_owned()
            )
        ]
    );
    assert_eq!(helper.verbs(), ["install_release"]);
    drop(helper);
    // a fresh ID after the failure
    let helper = FakeHelper::start(&d.0, executes);
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(s, 202, "{r}");
    let fresh = json(&r)["installation_id"].as_str().unwrap().to_owned();
    assert_ne!(fresh, failed_id);
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    let recs = installs(&h);
    assert_eq!(
        (
            recs[3].state,
            recs[3].generation,
            recs[3].installation_id.to_text()
        ),
        (InstallationState::Active, 1, fresh)
    );
    assert_eq!(
        helper.verbs_after(3),
        ["install_release", "activate_generation", "unit_control"]
    );
}

/// Refused before any queue write, each with nothing journalled: a `plugin` release for cp-023 is
/// `MGT_FIELD_INVALID` (a plugin names no instance; S2.7 3e B1); an instance outside `HOSTABLE_PROVIDERS` and
/// a malformed body are `MGT_FIELD_INVALID`; a member v1 does not serve and a desired state other than active are
/// `ERR_UNSUPPORTED`; an artifact that is not staged is the concealed not-found. PRESERVE: the provider release is
/// then accepted.
#[test]
fn refusals_queue_and_journal_nothing() {
    let d = tmp("install-refusals");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let mut unsupported = serde_json::json!({
        "release": {"artifact_digest": provider().to_string(), "package_id": "pk_1"},
        "target_instance": "cp-023", "expected_generation": "0", "desired_state": "active",
    });
    let unsupported_body = serde_json::to_vec(&unsupported).unwrap();
    unsupported["release"] = serde_json::json!({"artifact_digest": provider().to_string()});
    unsupported["desired_state"] = serde_json::json!("disabled");
    let disabled = serde_json::to_vec(&unsupported).unwrap();
    let unstaged = ArtifactDigest(sha256(b"not staged"));
    let journalled = journal_frames(&h).len();
    for (b, code) in [
        (body(&plugin(), "cp-023", "0"), "MGT_FIELD_INVALID"),
        (body(&provider(), "cp-099", "0"), "MGT_FIELD_INVALID"),
        (b"{\"release\":".to_vec(), "MGT_FIELD_INVALID"),
        (unsupported_body, "ERR_UNSUPPORTED"),
        (disabled, "ERR_UNSUPPORTED"),
        (body(&unstaged, "cp-023", "0"), "ERR_CONCEALED_NOT_FOUND"),
    ] {
        let (s, _, r) = create(&h, &admin, KEY, &b);
        let got = json(&r)
            .get("detail_code")
            .and_then(|c| c.as_str())
            .unwrap_or("ERR_CONCEALED_NOT_FOUND")
            .to_owned();
        assert_eq!(got, code, "{s} {r}");
        assert_eq!(queued(&d.0), 0, "{code}");
        assert_eq!(journal_frames(&h).len(), journalled, "{code}");
    }
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
}

/// SEAM-17 §3.14.2: a `native-dependency` release belongs to `/v1/system/service-upgrades`, so a reference from this
/// route fails with kind `validation_failed`. DENY: a staged, verified `native-dependency`, `core`, `data-service` and
/// `profile` release (the other service kinds take the same arm of `kind_refusal`) are each 422 `validation_failed`
/// `MGT_FIELD_INVALID` naming `release.artifact_digest`, with no frame journalled and no helper request queued; a
/// `plugin` named with a `target_instance` is the same 422 naming `target_instance` (S2.7 3e B1). PRESERVE: the
/// provider release is then accepted and reaches `active` through
/// `install_release` and `activate_generation`.
#[test]
fn native_dependency_is_refused_on_plugin_installations_with_validation_failed() {
    let d = tmp("install-kind-refusal");
    const NATIVE: &[u8] = br#"{"artifact_kind":"native-dependency","name":"libfixture"}"#;
    const CORE: &[u8] = br#"{"artifact_kind":"core","name":"nv-stx-core"}"#;
    const DATA: &[u8] = br#"{"artifact_kind":"data-service","name":"nv-stx-storage"}"#;
    const PROFILE: &[u8] = br#"{"artifact_kind":"profile","name":"p"}"#;
    stage(&d.0);
    stage_releases(
        &d.0,
        &[
            (ArtifactKind::NativeDependency, NATIVE, "1.0.0"),
            (ArtifactKind::Core, CORE, "1.0.0"),
            (ArtifactKind::DataService, DATA, "1.0.0"),
            (ArtifactKind::Profile, PROFILE, "1.0.0"),
        ],
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let (_, admin) = tokens(&h);
    let journalled = journal_frames(&h).len();
    for (n, (manifest, kind)) in [
        (NATIVE, "native-dependency"),
        (CORE, "core"),
        (DATA, "data-service"),
        (PROFILE, "profile"),
    ]
    .into_iter()
    .enumerate()
    {
        let digest = ArtifactDigest(sha256(manifest));
        let key = format!("ik_install_kind_{n:04}");
        let (s, _, r) = create(&h, &admin, &key, &body(&digest, "cp-023", "0"));
        let p = json(&r);
        assert_eq!(s, 422, "{kind}: {r}");
        assert_eq!(p["code"], "validation_failed", "{kind}: {r}");
        assert_eq!(p["detail_code"], "MGT_FIELD_INVALID", "{kind}: {r}");
        assert_eq!(
            p["field_errors"][0]["field_id"], "release.artifact_digest",
            "{kind}: {r}"
        );
        assert_eq!(
            p["field_errors"][0]["pointer"], "/release/artifact_digest",
            "{kind}: {r}"
        );
        assert_eq!(queued(&d.0), 0, "{kind}: nothing queued");
        assert!(helper.verbs().is_empty(), "{kind}: no helper request");
        assert_eq!(
            journal_frames(&h).len(),
            journalled,
            "{kind}: nothing journalled"
        );
    }
    // S2.7 3e B1: a plugin takes no target_instance; the provider form of one is validation_failed naming it
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_kind_plugin",
        &body(&plugin(), "cp-023", "0"),
    );
    let p = json(&r);
    assert_eq!(
        (s, &p["detail_code"], &p["field_errors"][0]["field_id"]),
        (
            422,
            &serde_json::json!("MGT_FIELD_INVALID"),
            &serde_json::json!("target_instance")
        ),
        "{r}"
    );
    assert_eq!(
        journal_frames(&h).len(),
        journalled,
        "plugin: nothing journalled"
    );
    assert!(helper.verbs().is_empty(), "no helper request on a refusal");
    // PRESERVE: the provider release still installs
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(
        helper.verbs_after(3),
        ["install_release", "activate_generation", "unit_control"]
    );
    assert_eq!(
        installs(&h).last().unwrap().state,
        InstallationState::Active
    );
}

/// No result in time: the outcome is unknown, so the `activating` record stands and the operation is
/// `awaiting_reconciliation` (never failed or succeeded). While it is in flight, another create on the node is
/// `ERR_FAILED_PREREQUISITE` with nothing journalled.
#[test]
fn no_helper_result_leaves_the_installation_awaiting_reconciliation() {
    let d = tmp("install-unknown");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_millis(300));
    let (_, admin) = tokens(&h);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    let journalled = journal_frames(&h).len();
    let (_, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-020", "0"),
    );
    assert_eq!(detail(&r), "ERR_FAILED_PREREQUISITE", "{r}");
    assert_eq!(journal_frames(&h).len(), journalled);
    assert_eq!(
        settled_op(&h, &op).state,
        OperationState::AwaitingReconciliation
    );
    let states: Vec<_> = installs(&h).iter().map(|r| r.state).collect();
    assert_eq!(states, [InstallationState::Activating]);
    // the one request it queued was never taken, and helper::submit withdrew it: it can never sit beside the next
    assert_eq!(queued(&d.0), 0);
}

/// S4.22 (row 43r8c R3): systemd's reason in the double's words, as `helper_start_refused` writes it.
const START_LIMIT_HIT: &str =
    "nv-stx-helper.service could not start: ActiveState=failed Result=start-limit-hit";

/// A helper start check that always reports the refused start, counting how often it was asked.
fn refused_start(
    asked: &Arc<std::sync::atomic::AtomicUsize>,
) -> crate::mgmt::package::HelperStartProbe {
    let a = Arc::clone(asked);
    Arc::new(move || {
        a.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Some(START_LIMIT_HIT.to_owned())
    })
}

/// S4.22 (row 43r8c R3: systemd refused `nv-stx-helper.service` with `start-limit-hit`, the queue was never drained and
/// the install went `Unknown` after 300 s). With the helper's start refused and nothing draining the queue, the create
/// settles at once, well inside its 60 s wait: `failed{1}` `DEP_HELPER_REFUSED`, the operation failed with it, never
/// `awaiting_reconciliation`; the request, never taken, is withdrawn, and the node takes the next create.
#[test]
fn s422_a_refused_helper_start_fails_the_install_at_once_never_unknown() {
    let d = tmp("install-start-refused");
    stage(&d.0);
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let h = install_host_probed(&d.0, Duration::from_secs(60), Some(refused_start(&asked)));
    let (_, admin) = tokens(&h);
    let began = std::time::Instant::now();
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    let rec = settled_op(&h, &op);
    assert_eq!(
        (rec.state, rec.error_detail_code.as_deref()),
        (OperationState::Failed, Some("DEP_HELPER_REFUSED"))
    );
    assert!(
        began.elapsed() < Duration::from_secs(30),
        "settled at once, not after the wait: {:?}",
        began.elapsed()
    );
    let recs = installs(&h);
    assert_eq!(
        recs.iter()
            .map(|r| (r.state, r.dep_code.as_deref()))
            .collect::<Vec<_>>(),
        [
            (InstallationState::Activating, None),
            (InstallationState::Failed, Some("DEP_HELPER_REFUSED"))
        ]
    );
    assert!(asked.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    assert_eq!(queued(&d.0), 0, "the untaken request was withdrawn");
    // the node is not left in flight: the next create is accepted (and refused the same way)
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_install_create_0002",
        &body(&provider(), "cp-023", "0"),
    );
    assert_eq!(s, 202, "{r}");
}

/// An answer that comes after the start check's grace: the helper took the request at once and works on it.
fn executes_slowly(_: &HelperRequest) -> (Outcome, Option<&'static str>) {
    std::thread::sleep(nv_stx_config::helper::START_GRACE + Duration::from_millis(500));
    (Outcome::Executed, None)
}

/// S4.22 DENY: the start check refuses only a request still untaken. A helper that took the request and answers after
/// the grace is waited for, even with the check reporting a failed unit: the install settles `active`. PRESERVE: with
/// no refused start reported, a request nobody takes still ends `awaiting_reconciliation` after the wait (the timeout
/// path for a helper that started but did not answer).
#[test]
fn s422_the_start_check_never_refuses_a_taken_request_and_the_timeout_path_stays() {
    let d = tmp("install-start-taken");
    stage(&d.0);
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let h = install_host_probed(&d.0, Duration::from_secs(60), Some(refused_start(&asked)));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes_slowly);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    // two answers of 2.5 s each: inside settled_op's 10 s
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(
        installs(&h).last().unwrap().state,
        InstallationState::Active
    );
    assert_eq!(
        helper.verbs_after(2)[..2],
        ["install_release", "activate_generation"]
    );
    drop(helper);

    let d = tmp("install-start-unknown");
    stage(&d.0);
    let quiet: crate::mgmt::package::HelperStartProbe = Arc::new(|| None);
    let wait = nv_stx_config::helper::START_GRACE + Duration::from_secs(2);
    let h = install_host_probed(&d.0, wait, Some(quiet));
    let (_, admin) = tokens(&h);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        settled_op(&h, &op).state,
        OperationState::AwaitingReconciliation
    );
    assert_eq!(
        installs(&h).iter().map(|r| r.state).collect::<Vec<_>>(),
        [InstallationState::Activating]
    );
    assert_eq!(queued(&d.0), 0);
}

/// S4.22: `helper_start_refused` reads `systemctl show`'s `ActiveState` and `Result`: a `failed` unit whose `Result`
/// says systemd never ran the helper (`start-limit-hit`, `resources`) is a refused start naming it; a failed run
/// (`exit-code`), any other state, or a `systemctl` that cannot run, is not (the wait runs on).
#[test]
fn s422_the_helper_start_check_reads_systemctl_show() {
    use crate::footprint::FootprintSources;
    struct Show(Option<&'static str>);
    impl FootprintSources for Show {
        fn read_file(&self, _: &Path) -> std::io::Result<String> {
            Err(std::io::Error::other("unused"))
        }
        fn systemctl_show(&self, unit: &str, props: &[&str]) -> std::io::Result<String> {
            assert_eq!(
                (unit, props),
                ("nv-stx-helper.service", &["ActiveState", "Result"][..])
            );
            self.0
                .map(str::to_owned)
                .ok_or_else(|| std::io::Error::other("systemctl show exited non-zero"))
        }
        fn dir_apparent_size(&self, _: &Path) -> Result<u64, &'static str> {
            Err("unused")
        }
        fn monotonic_ms(&self) -> Option<u64> {
            None
        }
        fn wall_unix_millis(&self) -> Option<u64> {
            None
        }
        fn path_exists(&self, _: &Path) -> bool {
            false
        }
    }
    use crate::mgmt::installations::helper_start_refused as check;
    assert_eq!(
        check(&Show(Some("ActiveState=failed\nResult=start-limit-hit\n"))).as_deref(),
        Some(START_LIMIT_HIT)
    );
    assert_eq!(
        check(&Show(Some("ActiveState=failed\nResult=resources\n"))).as_deref(),
        Some("nv-stx-helper.service could not start: ActiveState=failed Result=resources")
    );
    for quiet in [
        Some("ActiveState=inactive\nResult=success\n"),
        Some("ActiveState=activating\nResult=success\n"),
        // the helper ran and exited 78 on a settled refusal: the .path unit starts it again for the next request
        Some("ActiveState=failed\nResult=exit-code\n"),
        Some("ActiveState=failed\n"),
        Some("Result=start-limit-hit\n"),
        None,
    ] {
        assert_eq!(check(&Show(quiet)), None, "{quiet:?}");
    }
}

// S2.2 task 5b: the update route, and both routes and the operation read over the console channel
mod channel;
mod meta_first;
mod plugin;
mod provider_edge;
mod removal;
mod restart_reconcile;
mod revoke;
mod service_upgrades;
mod storage_admission;
mod updates;
