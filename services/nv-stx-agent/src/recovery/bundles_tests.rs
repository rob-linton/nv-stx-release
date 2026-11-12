//! `POST /v1/recovery/bundles` (WP-D1-18 slice 5, SEAM-17 §3.19 Import bundle row), end to end through
//! `recovery::socket::respond` on the slice 1b test bed ([`super::login_tests`]), over a packages store whose journal
//! holds staged `0x8030` records with their trees and kept manifests (as `super::providers_tests` stages them) and an
//! operator trust policy file the test rewrites. Each DENY is paired with the ALLOW on the same fixture, and each
//! checks what was written: one audit frame for an answered verdict, none for a refusal, never a state record.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use nv_stx_config::staged_artifact::{
    self as staged_rec, Mode, PlatformFact, ProvenanceCode, SignatureCode, Signer, SignerAlg,
    StagedArtifactRecord, StagedState,
};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::recovery::{BundleVerdict, RECOVERY_BUNDLES_PATH, RecoveryBundleImported};
use nv_stx_telemetry::audit::kinds::{EXT_PACKAGE_REJECTED, EXT_PACKAGE_VERIFIED};
use nv_stx_telemetry::audit::proto::{AuditEvent, actor::Actor, audit_outcome::Outcome};
use nv_stx_types::id::{NodeId, PackageUploadId, PrincipalId};
use nv_stx_types::{ArtifactDigest, ArtifactKind};

use super::bundles::ACTION_RECOVERY_BUNDLES;
use super::evidence_tests::{assert_refused, claimed_token};
use super::login_tests::{
    Kp, NODE_BYTES, challenge, host, json, mgmt, rec, session_req, set_policy, tmp, token,
};
use super::resume_tests::facts;
use crate::bootstrap_store::Journal;
use crate::journal::store::{AUDIT_RECORD, Store};
use crate::mgmt::local::ClaimHost;
use crate::mgmt::package::{PackageHost, staged_manifest};

/// The publisher and key the test trust policy admits, and its admitted kinds.
const PUBLISHER: &str = "fixture-publisher";
const KEY_ID: &str = "bundle-publisher-1";

/// One staged artifact of the fixture: its kept manifest bytes (their SHA-256 is its digest) and record facts.
struct Art {
    manifest: Vec<u8>,
    kind: ArtifactKind,
    name: &'static str,
    mode: Mode,
    signed_by: Option<&'static str>,
    upload: u8,
}

impl Art {
    fn digest(&self) -> ArtifactDigest {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &self.manifest);
        ArtifactDigest(<[u8; 32]>::try_from(d.as_ref()).unwrap())
    }

    /// A production artifact of `kind` named `name`, signed by the fixture key, from upload `upload`.
    fn signed(kind: ArtifactKind, name: &'static str, upload: u8) -> Self {
        let k = serde_json::to_value(kind).unwrap();
        Self {
            manifest: format!(
                r#"{{"artifact_kind":{k},"name":"{name}","version":"1.0.{upload}"}}"#
            )
            .into_bytes(),
            kind,
            name,
            mode: Mode::Production,
            signed_by: Some(KEY_ID),
            upload,
        }
    }

    /// A production `profile` pinning `pins` (name, kind, digest), from upload `upload`.
    fn profile(pins: &[(&str, ArtifactKind, ArtifactDigest)], upload: u8) -> Self {
        let deps: Vec<serde_json::Value> = pins
            .iter()
            .map(|(n, k, d)| {
                serde_json::json!({"name": n, "artifact_kind": k, "artifact_digest": d.to_string()})
            })
            .collect();
        let manifest = serde_json::to_vec(&serde_json::json!({
            "artifact_kind": "profile", "name": "recovery-bundle", "dependencies": deps
        }))
        .unwrap();
        Self {
            manifest,
            ..Self::signed(ArtifactKind::Profile, "recovery-bundle", upload)
        }
    }

    fn record(&self) -> StagedArtifactRecord {
        let (signature_status, signers, development_epoch) = match (self.mode, self.signed_by) {
            (Mode::Production, Some(k)) => (
                SignatureCode::Verified,
                vec![Signer {
                    key_id: k.to_owned(),
                    alg: SignerAlg::Ed25519,
                    publisher_id: PUBLISHER.to_owned(),
                }],
                None,
            ),
            (Mode::Production, None) => (SignatureCode::Verified, Vec::new(), None),
            (Mode::Development, _) => (SignatureCode::NotRequiredDevelopment, Vec::new(), Some(7)),
        };
        StagedArtifactRecord {
            artifact: self.digest().0,
            kind: self.kind,
            name: self.name.to_owned(),
            version: format!("1.0.{}", self.upload),
            mode: self.mode,
            development_epoch,
            signature_status,
            provenance_status: ProvenanceCode::Verified,
            signers,
            builder: None,
            trust_generation: 1,
            trust_timestamp_sequence: None,
            platform_match: vec![PlatformFact::Triple],
            verified_at_journal_seq: 1,
            verifier_version: "nv-stx-agent/test".to_owned(),
            staged_state: StagedState::Staged,
            upload_id: PackageUploadId::from_bytes([self.upload; 16]).unwrap(),
            owner: PrincipalId::from_bytes([2; 16]).unwrap(),
            release_id: format!("{}-1.0.{}", self.name, self.upload),
            removal: None,
        }
    }
}

/// The admissible pre-release policy of the artifact fixtures, its publisher key renamed to [`KEY_ID`] (a `fixture-`
/// key ID is refused outside a fixture-class policy), admitting `kinds`, revoking `revoked_keys`.
fn trust_json(kinds: &[&str], revoked_keys: &[&str]) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/artifact/policy-pre-release-with-fixture-key.json");
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    v["publishers"][0]["keys"][0]["key_id"] = serde_json::json!(KEY_ID);
    v["publishers"][0]["allowed_kinds"] = serde_json::json!(kinds);
    v["roots"] = v["publishers"][0]["keys"].clone();
    v["freshness"]["revoked_keys"] = serde_json::json!(revoked_keys);
    serde_json::to_vec(&v).unwrap()
}

/// Every kind the fixture stages.
const KINDS: &[&str] = &["profile", "native-dependency", "provider"];

/// Journals `arts` on `j` and writes their trees and kept manifests under `d/packages/staged`, before the store opens.
fn stage(d: &Path, j: &Arc<Mutex<dyn Journal>>, arts: &[&Art]) {
    let staged = d.join("packages/staged");
    for a in arts {
        let r = a.record();
        j.lock()
            .unwrap()
            .append_batch(&[(
                staged_rec::RECORD_TYPE,
                r.payload_version(),
                staged_rec::encode(&r).unwrap(),
            )])
            .unwrap();
        fs::create_dir_all(staged.join(a.digest().to_string()).join("bin")).unwrap();
        staged_manifest::write(&staged, &a.digest(), &a.manifest, "t").unwrap();
    }
}

/// A claim host over `j` for `node` with a packages store over the same journal (`arts` staged) whose operator trust
/// policy is `d/trust.json` (written with every fixture kind); returns the host and the policy path.
fn bundle_host(
    d: &Path,
    j: Arc<Mutex<dyn Journal>>,
    node: NodeId,
    devmode: Option<Arc<crate::devmode::DevMode>>,
    arts: &[&Art],
) -> (Arc<ClaimHost>, PathBuf) {
    stage(d, &j, arts);
    let trust = d.join("trust.json");
    fs::write(&trust, trust_json(KINDS, &[])).unwrap();
    let p = PackageHost::open(
        &d.join("packages"),
        trust.clone(),
        facts(),
        1_762_400_000_000,
        Arc::clone(&j),
    )
    .unwrap();
    let h = ClaimHost::open(j, node, 1_762_400_000_000)
        .unwrap()
        .0
        .with_devmode(devmode)
        .with_packages(Some(Arc::new(p)));
    (Arc::new(h), trust)
}

/// [`bundle_host`] over a real store in `d`.
fn store_host(d: &Path, arts: &[&Art]) -> (Arc<ClaimHost>, PathBuf) {
    fs::create_dir_all(d).unwrap();
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), NODE_BYTES).unwrap(),
    ));
    bundle_host(d, j, NodeId::from_bytes(NODE_BYTES).unwrap(), None, arts)
}

/// `POST /v1/recovery/bundles` with `bearer` when given, and `body`.
fn bundles_req(bearer: Option<&str>, body: &str) -> Vec<u8> {
    let auth = bearer.map_or(String::new(), |t| format!("authorization: Bearer {t}\r\n"));
    format!(
        "POST {RECOVERY_BUNDLES_PATH} HTTP/1.1\r\nhost: localhost\r\n{auth}content-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The request body naming `d`.
fn body_of(d: &ArtifactDigest) -> String {
    format!(r#"{{"staged_artifact_digest":"{d}"}}"#)
}

/// The host journal's frames now.
fn frames(h: &Arc<ClaimHost>) -> Vec<Frame> {
    h.recovery.journal().lock().unwrap().frames().to_vec()
}

/// The decoded audit events of `f`.
fn audits(f: &[Frame]) -> Vec<AuditEvent> {
    f.iter()
        .filter(|x| x.record_type == AUDIT_RECORD)
        .map(|x| {
            nv_stx_telemetry::audit::decode(&x.payload)
                .unwrap()
                .event()
                .clone()
        })
        .collect()
}

/// The frames written since `before`: exactly one, an audit record; its decoded event.
fn one_audit(h: &Arc<ClaimHost>, before: usize, case: &str) -> AuditEvent {
    let now = frames(h);
    let new = now.get(before..).unwrap_or_default();
    assert_eq!(new.len(), 1, "{case}: {} frames written", new.len());
    assert_eq!(new[0].record_type, AUDIT_RECORD, "{case}: a state record");
    audits(new).remove(0)
}

/// A 200 decoded strictly.
fn imported(case: &str, (s, head, body): &(u16, String, String)) -> RecoveryBundleImported {
    assert_eq!(*s, 200, "{case}: {body}");
    assert!(
        head.contains("content-type: application/json"),
        "{case}: {head}"
    );
    serde_json::from_str(body).unwrap()
}

/// The registry row's `audit_code` (the oracle for [`ACTION_RECOVERY_BUNDLES`]).
fn registry_audit_code() -> Option<u16> {
    nv_stx_mgmt_api::ROUTES
        .iter()
        .find(|r| r.path_template == RECOVERY_BUNDLES_PATH)
        .and_then(|r| r.audit_code)
}

/// The gate (CT-MGT-33 unit part). DENY, each with its registered status and a non-empty problem, and no frame written:
/// no token from uid 0 (node-root alone) and from uid 1000, and this node's ordinary `nvx1a_` node.admin session, 401
/// `AUZ_TOKEN_INVALID` on the recovery socket; the recovery token on `agent.mgmt`, 401; a node.admin session asking on
/// `agent.mgmt`, 421 `MGT_AUTHORITY_MISMATCH`; this node's recovery session with a body that is not the strict
/// request, 400; a body over the row's 16 KiB, 413; no packages store, 503 `ERR_DEPENDENCY_UNAVAILABLE`, never a
/// success. ALLOW: this node's recovery session, 200, one audit frame and nothing else.
#[test]
fn recovery_bundles_needs_this_nodes_recovery_session() {
    let d = tmp("bundles-gate");
    let art = Art::signed(ArtifactKind::Provider, "nv-stx-cp-023-admin", 1);
    let (h, _) = store_host(&d.0, &[&art]);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    // the claim's own (restricted) session, then the administrator's ordinary, unrestricted node.admin login
    let admin = claimed_token(&h);
    let login_body =
        r#"{"mechanism":"local","username":"admin","password":"correct horse battery staple"}"#;
    let (s, _, b) = mgmt(
        &h,
        format!(
            "POST /v1/auth/sessions HTTP/1.1\r\ncontent-length: {}\r\n\r\n{login_body}",
            login_body.len()
        )
        .as_bytes(),
    );
    assert_eq!(s, 201, "{b}");
    let node_admin = json(&b)["access_token"].as_str().unwrap().to_owned();
    assert!(node_admin.starts_with("nvx1a_"));
    let body = body_of(&art.digest());
    let before = frames(&h).len();
    let nothing = |case: &str| assert_eq!(frames(&h).len(), before, "{case}: a frame was written");
    for (case, uid, bearer) in [
        ("no token (node-root alone)", 0, None),
        ("no token (uid 1000)", 1000, None),
        (
            "a node.admin nvx1a_ session",
            1000,
            Some(node_admin.as_str()),
        ),
        (
            "a node.admin nvx1a_ session from uid 0",
            0,
            Some(node_admin.as_str()),
        ),
        ("the claim's nvx1a_ session", 1000, Some(admin.as_str())),
    ] {
        let r = rec(&h, uid, &bundles_req(bearer, &body));
        assert_refused(case, &r, "AUZ_TOKEN_INVALID");
        assert!(r.1.contains("www-authenticate: Bearer"), "{case}");
        nothing(case);
    }
    let r = mgmt(&h, &bundles_req(Some(&tok), &body));
    assert_refused("the recovery token on agent.mgmt", &r, "AUZ_TOKEN_INVALID");
    nothing("the recovery token on agent.mgmt");
    let r = mgmt(&h, &bundles_req(Some(&node_admin), &body));
    assert_refused(
        "a node.admin session on agent.mgmt",
        &r,
        "MGT_AUTHORITY_MISMATCH",
    );
    nothing("a node.admin session on agent.mgmt");
    for bad in [
        String::new(),
        "[]".to_owned(),
        format!(r#"{{"staged_artifact_digest":"{}","x":1}}"#, art.digest()),
        r#"{"staged_artifact_digest":"sha256:00"}"#.to_owned(),
    ] {
        let r = rec(&h, 1000, &bundles_req(Some(&tok), &bad));
        assert_refused(&format!("body {bad:?}"), &r, "ERR_MALFORMED_MESSAGE");
        nothing("a malformed body");
    }
    let big = "x".repeat(16 * 1024 + 1);
    let r = rec(&h, 1000, &bundles_req(Some(&tok), &big));
    assert_eq!(r.0, 413, "{}", r.2);
    nothing("a body over the row's max_bytes");
    let bare_dir = tmp("bundles-bare");
    let bare = host(&bare_dir.0);
    let b = Kp::new();
    set_policy(&bare, &[b.pk()], None);
    let bare_tok = token(&bare, 1000, &b);
    let r = rec(&bare, 1000, &bundles_req(Some(&bare_tok), &body));
    assert_refused("no packages store", &r, "ERR_DEPENDENCY_UNAVAILABLE");
    // ALLOW
    let v = imported(
        "a recovery session",
        &rec(&h, 1000, &bundles_req(Some(&tok), &body)),
    );
    assert!(v.importable);
    assert_eq!(v.bundle.verdict, BundleVerdict::Staged);
    one_audit(&h, before, "a recovery session");
}

/// ALLOW: a `profile` whose two pins are staged, signed and of the pinned kind and name is importable: the bundle and
/// both members `staged`, in manifest order, with the records' kinds, names and versions. One frame is written, the
/// `ext.package.verified` audit record: action 87 (the registry row's audit_code), origin_flags bit 1, the recovery
/// principal and its session as the actor, the profile's staged package (its upload ID) as the target, the request's
/// ID. No state record: the staged set is unchanged. `GET /v1/recovery` lists the route possible. A repeat writes a
/// second record (no Idempotency-Key, naturally repeatable).
#[test]
fn recovery_bundles_verifies_a_profile_and_its_pins_and_audits_first() {
    let d = tmp("bundles-allow");
    let dep = Art::signed(ArtifactKind::NativeDependency, "nvidia-shim", 2);
    let prov = Art::signed(ArtifactKind::Provider, "nv-stx-cp-019-tikv", 3);
    let profile = Art::profile(
        &[
            ("nvidia-shim", ArtifactKind::NativeDependency, dep.digest()),
            ("nv-stx-cp-019-tikv", ArtifactKind::Provider, prov.digest()),
        ],
        1,
    );
    let (h, _) = store_host(&d.0, &[&dep, &prov, &profile]);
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
    let session = login["session"]["session_id"].as_str().unwrap().to_owned();
    let before = frames(&h).len();
    let v = imported(
        "an importable profile",
        &rec(
            &h,
            1000,
            &bundles_req(Some(&tok), &body_of(&profile.digest())),
        ),
    );
    assert!(v.importable);
    assert_eq!(v.node_id, NodeId::from_bytes(NODE_BYTES).unwrap().to_text());
    assert_eq!(v.bundle.artifact_digest, profile.digest());
    assert_eq!(v.bundle.kind, ArtifactKind::Profile);
    assert_eq!(v.bundle.verdict, BundleVerdict::Staged);
    let got: Vec<_> = v
        .members
        .iter()
        .map(|m| {
            (
                m.artifact_digest,
                m.kind,
                m.name.as_str(),
                m.version.as_str(),
                m.verdict,
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                dep.digest(),
                ArtifactKind::NativeDependency,
                "nvidia-shim",
                "1.0.2",
                BundleVerdict::Staged
            ),
            (
                prov.digest(),
                ArtifactKind::Provider,
                "nv-stx-cp-019-tikv",
                "1.0.3",
                BundleVerdict::Staged
            ),
        ]
    );
    let ev = one_audit(&h, before, "an importable profile");
    assert_eq!(ev.kind_code, EXT_PACKAGE_VERIFIED);
    assert_eq!(registry_audit_code(), Some(87));
    assert_eq!(Some(ev.action), registry_audit_code().map(u32::from));
    assert_eq!(ev.action, ACTION_RECOVERY_BUNDLES);
    assert_eq!(ev.origin_flags, 1 << 1);
    assert!(matches!(
        ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()),
        Some(Outcome::Succeeded(_))
    ));
    let Some(Actor::Principal(p)) = ev.actor.as_ref().and_then(|x| x.actor.as_ref()) else {
        panic!("no principal actor");
    };
    assert_eq!(
        PrincipalId::from_bytes(<[u8; 16]>::try_from(p.principal_id.as_slice()).unwrap())
            .unwrap()
            .to_text(),
        principal
    );
    assert_eq!(p.session_id.len(), 16);
    assert!(!session.is_empty());
    let target = ev.target.as_ref().unwrap();
    assert_eq!(target.resource_kind, "staged_package");
    assert_eq!(target.resource_id, vec![1u8; 16]);
    assert_eq!(ev.request_id.len(), 16);
    // the status lists the route possible
    let (s, _, st) = rec(
        &h,
        1000,
        &super::login_tests::get(nv_stx_mgmt_api::recovery::RECOVERY_PATH, Some(&tok)),
    );
    assert_eq!(s, 200, "{st}");
    let ops = json(&st)["operations"].as_array().unwrap().clone();
    let row = ops
        .iter()
        .find(|o| o["operation"] == "recovery.bundles.create")
        .unwrap();
    assert_eq!(row["possible"], true, "{row}");
    // a repeat audits again
    let n = frames(&h).len();
    let again = imported(
        "a repeat",
        &rec(
            &h,
            1000,
            &bundles_req(Some(&tok), &body_of(&profile.digest())),
        ),
    );
    assert_eq!(again.members, v.members);
    one_audit(&h, n, "a repeat");
    // no recovery token reached the journal
    for f in frames(&h) {
        assert!(!f.payload.windows(6).any(|w| w == b"nvx1v_"));
    }
}

/// DENY: a profile pinning one staged artifact, one digest nothing serves and one staged under another name is not
/// importable: verdicts `staged`, `not_staged` (the pin's kind and name, an empty version) and `pin_mismatch`, the
/// answer still 200, and its one frame the `ext.package.rejected` record (action 87, failed `DEP_DEPENDENCY_MISSING`).
/// ALLOW on the same store: the staged pin alone, as a bundle of one, is importable.
#[test]
fn recovery_bundles_reports_a_missing_or_mismatched_pin_and_audits_the_rejection() {
    let d = tmp("bundles-pins");
    let dep = Art::signed(ArtifactKind::NativeDependency, "nvidia-shim", 2);
    let other = Art::signed(ArtifactKind::Provider, "nv-stx-cp-005", 3);
    let absent = ArtifactDigest([0x5A; 32]);
    let profile = Art::profile(
        &[
            ("nvidia-shim", ArtifactKind::NativeDependency, dep.digest()),
            ("nv-stx-cp-023-admin", ArtifactKind::Provider, absent),
            ("nv-stx-cp-019-tikv", ArtifactKind::Provider, other.digest()),
        ],
        1,
    );
    let (h, _) = store_host(&d.0, &[&dep, &other, &profile]);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    let before = frames(&h).len();
    let v = imported(
        "a profile with bad pins",
        &rec(
            &h,
            1000,
            &bundles_req(Some(&tok), &body_of(&profile.digest())),
        ),
    );
    assert!(!v.importable);
    assert_eq!(v.bundle.verdict, BundleVerdict::Staged);
    let verdicts: Vec<_> = v.members.iter().map(|m| m.verdict).collect();
    assert_eq!(
        verdicts,
        [
            BundleVerdict::Staged,
            BundleVerdict::NotStaged,
            BundleVerdict::PinMismatch
        ]
    );
    assert_eq!(v.members[1].artifact_digest, absent);
    assert_eq!(v.members[1].name, "nv-stx-cp-023-admin");
    assert_eq!(v.members[1].kind, ArtifactKind::Provider);
    assert_eq!(v.members[1].version, "");
    assert_eq!(
        v.members[2].name, "nv-stx-cp-005",
        "the staged record's name"
    );
    let ev = one_audit(&h, before, "a profile with bad pins");
    assert_eq!(ev.kind_code, EXT_PACKAGE_REJECTED);
    assert_eq!(ev.action, ACTION_RECOVERY_BUNDLES);
    assert_eq!(ev.origin_flags, 1 << 1);
    let Some(Outcome::Failed(f)) = ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()) else {
        panic!("not a failed outcome");
    };
    assert_eq!(f.error_code, "DEP_DEPENDENCY_MISSING");
    // ALLOW: the staged pin alone
    let n = frames(&h).len();
    let one = imported(
        "a bundle of one",
        &rec(&h, 1000, &bundles_req(Some(&tok), &body_of(&dep.digest()))),
    );
    assert!(one.importable);
    assert!(one.members.is_empty());
    assert_eq!(
        one_audit(&h, n, "a bundle of one").kind_code,
        EXT_PACKAGE_VERIFIED
    );
}

/// DENY: a development-verified bundle on a node that is not in development at its epoch is `dev_only_ineligible`
/// (`DEP_DEV_ONLY_ARTIFACT`); a bundle whose kept manifest no longer hashes to its digest is `manifest_unreadable`
/// (`DEP_ARTIFACT_DIGEST_MISMATCH`), and a profile's pins are then not read. ALLOW on the same store: an intact
/// production bundle is staged.
#[test]
fn recovery_bundles_refuses_an_ineligible_or_corrupt_bundle() {
    let d = tmp("bundles-dev");
    let dev = Art {
        mode: Mode::Development,
        signed_by: None,
        ..Art::signed(ArtifactKind::Plugin, "dev-plugin", 4)
    };
    let pin = Art::signed(ArtifactKind::NativeDependency, "nvidia-shim", 2);
    let profile = Art::profile(
        &[("nvidia-shim", ArtifactKind::NativeDependency, pin.digest())],
        1,
    );
    let ok = Art::signed(ArtifactKind::Provider, "nv-stx-cp-023-admin", 3);
    let (h, _) = store_host(&d.0, &[&dev, &pin, &profile, &ok]);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    let cases = [
        (
            &dev,
            BundleVerdict::DevOnlyIneligible,
            "DEP_DEV_ONLY_ARTIFACT",
        ),
        (
            &profile,
            BundleVerdict::ManifestUnreadable,
            "DEP_ARTIFACT_DIGEST_MISMATCH",
        ),
    ];
    // the profile's kept manifest is changed after staging
    let kept = staged_manifest::path(&d.0.join("packages/staged"), &profile.digest());
    fs::write(
        &kept,
        br#"{"artifact_kind":"profile","name":"recovery-bundle","dependencies":[]}"#,
    )
    .unwrap();
    for (art, want, code) in cases {
        let n = frames(&h).len();
        let v = imported(
            code,
            &rec(&h, 1000, &bundles_req(Some(&tok), &body_of(&art.digest()))),
        );
        assert!(!v.importable, "{code}");
        assert_eq!(v.bundle.verdict, want, "{code}");
        assert!(v.members.is_empty(), "{code}: pins read");
        let ev = one_audit(&h, n, code);
        assert_eq!(ev.kind_code, EXT_PACKAGE_REJECTED, "{code}");
        let Some(Outcome::Failed(f)) = ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()) else {
            panic!("{code}: not a failed outcome");
        };
        assert_eq!(f.error_code, code);
    }
    // ALLOW
    let v = imported(
        "an intact bundle",
        &rec(&h, 1000, &bundles_req(Some(&tok), &body_of(&ok.digest()))),
    );
    assert!(v.importable);
}

/// The "verifies signed" half. DENY: once the trust policy in force no longer admits the signer (its kind dropped from
/// the publisher, then its key revoked), the bundle is `untrusted` (`DEP_SIGNER_NOT_TRUSTED`), one rejected record each;
/// with no trust policy in force a signed bundle is refused 503 `ERR_DEPENDENCY_UNAVAILABLE` and nothing is written.
/// ALLOW: the same bundle under the policy that admits its signer is staged.
#[test]
fn recovery_bundles_rechecks_the_signer_under_the_trust_policy_in_force() {
    let d = tmp("bundles-trust");
    let art = Art::signed(ArtifactKind::Provider, "nv-stx-cp-023-admin", 1);
    let (h, trust) = store_host(&d.0, &[&art]);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    let ask = || rec(&h, 1000, &bundles_req(Some(&tok), &body_of(&art.digest())));
    // ALLOW first
    let n = frames(&h).len();
    assert!(imported("admitted", &ask()).importable);
    one_audit(&h, n, "admitted");
    for (case, policy) in [
        ("the kind no longer admitted", trust_json(&["profile"], &[])),
        ("the key revoked", trust_json(KINDS, &[KEY_ID])),
    ] {
        fs::write(&trust, policy).unwrap();
        let n = frames(&h).len();
        let v = imported(case, &ask());
        assert!(!v.importable, "{case}");
        assert_eq!(v.bundle.verdict, BundleVerdict::Untrusted, "{case}");
        let ev = one_audit(&h, n, case);
        assert_eq!(ev.kind_code, EXT_PACKAGE_REJECTED, "{case}");
        let Some(Outcome::Failed(f)) = ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()) else {
            panic!("{case}: not a failed outcome");
        };
        assert_eq!(f.error_code, "DEP_SIGNER_NOT_TRUSTED", "{case}");
    }
    fs::remove_file(&trust).unwrap();
    let n = frames(&h).len();
    let r = ask();
    assert_refused("no trust policy", &r, "ERR_DEPENDENCY_UNAVAILABLE");
    assert_eq!(frames(&h).len(), n, "no trust policy: a frame was written");
    // ALLOW again under the admitting policy
    fs::write(&trust, trust_json(KINDS, &[])).unwrap();
    assert!(imported("admitted again", &ask()).importable);
}

/// DENY: a digest nothing serves is the concealed 404 `ERR_CONCEALED_NOT_FOUND`, and nothing is written. ALLOW on the
/// same store: the staged digest is answered.
#[test]
fn recovery_bundles_answers_404_for_an_unstaged_digest_and_writes_nothing() {
    let d = tmp("bundles-404");
    let art = Art::signed(ArtifactKind::Provider, "nv-stx-cp-023-admin", 1);
    let (h, _) = store_host(&d.0, &[&art]);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    let n = frames(&h).len();
    let r = rec(
        &h,
        1000,
        &bundles_req(Some(&tok), &body_of(&ArtifactDigest([0x33; 32]))),
    );
    // the concealed 404 carries no detail_code: it reads exactly like a route that does not exist
    assert_eq!(r.0, 404, "{}", r.2);
    assert!(
        r.1.contains("content-type: application/problem+json"),
        "{}",
        r.1
    );
    assert_eq!(json(&r.2)["code"], "not_found", "{}", r.2);
    assert!(json(&r.2).get("detail_code").is_none(), "{}", r.2);
    assert_eq!(frames(&h).len(), n, "a frame was written");
    assert!(
        imported(
            "staged",
            &rec(&h, 1000, &bundles_req(Some(&tok), &body_of(&art.digest())))
        )
        .importable
    );
}

/// DENY (WP-D1-18 task 5, SEAM-17 INV-MGT-07, SEAM-18 INV-TEL-02): on an activated card whose journal's audit reserve
/// is full, the import is refused 503 `MGT_LOCAL_PERSIST_FAILED` with a non-empty problem, and no verdict is answered
/// and no frame written. ALLOW on the same card once the reserve has room: 200 and one `ext.package.verified` record.
#[test]
fn recovery_bundles_answers_no_verdict_when_the_journal_cannot_persist() {
    let d = tmp("bundles-full");
    let c = crate::devmode::tests::dev_card(&d.0.join("card"), true);
    let node = NodeId::from_bytes(crate::devmode::tests::NODE).unwrap();
    let art = Art::signed(ArtifactKind::Provider, "nv-stx-cp-023-admin", 1);
    let (h, _) = bundle_host(
        &d.0,
        c.dyn_journal(),
        node,
        Some(Arc::clone(&c.dev)),
        &[&art],
    );
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    c.journal.lock().unwrap().audit_full = true;
    let before = c.frames().len();
    let r = rec(&h, 1000, &bundles_req(Some(&tok), &body_of(&art.digest())));
    assert_refused("a full audit reserve", &r, "MGT_LOCAL_PERSIST_FAILED");
    assert_eq!(r.0, 503, "{}", r.2);
    assert!(!r.2.contains("importable"), "a verdict was answered");
    assert_eq!(c.frames().len(), before, "a frame was written");
    // ALLOW: room again
    c.journal.lock().unwrap().audit_full = false;
    assert!(
        imported(
            "room again",
            &rec(&h, 1000, &bundles_req(Some(&tok), &body_of(&art.digest())))
        )
        .importable
    );
    assert_eq!(c.frames().len(), before + 1);
    assert!(c.audit_kinds().contains(&EXT_PACKAGE_VERIFIED));
}
