//! `nv-stx-helper core-update` (WP-D0-02 (B) 2b, XO ruling (ii) conditions 2 and 3). ALLOW: a matching core is
//! installed from the checked bytes and the agent restarted. DENY: a staged `.deb` swapped after the agent verified
//! it, a tampered `.deb`, a manifest that is not the verified one and a malformed request are refused before `dpkg`,
//! leave the installed core untouched, record `failed` and exit with a typed status; the request is removed every time.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_build::deb::{self, Control, DebSpec, EXEC_MODE, Entry, FILE_MODE};
use nv_stx_config::core_update::REQUEST_SCHEMA;
use nv_stx_config::updater_journal::{Step, UpdaterProgress, UpdaterStepRecord};
use nv_stx_package::core_deb::{CORE_BIN_DIR, CheckedCoreDeb};
use nv_stx_package::digest::hex;
use nv_stx_package::json::jcs;
use nv_stx_package::{ArtifactDigest, artifact_digest, sha256};
use nv_stx_types::id::OperationId;
use rustix::fs::{Mode, OFlags};
use serde_json::json;

use nv_stx_config::core_update::CoreUpdateRequest;
use nv_stx_config::upgrade_record::{
    CheckResult, CoreUpgradeRecord, Drain, PlanCheckRecord, StateCode,
};
use nv_stx_types::generation::DevelopmentEpoch;

use super::{
    Authority, Done, InstallFile, Owners, Ports, Refusal, SystemPorts, Taken, core_update,
    refusal_line,
};
use crate::accounts::AgentIds;
use crate::prepare::ChildStatus;
use crate::{EX_CONFIG, EX_SOFTWARE};

const BINS: [&str; 3] = ["nv-stx-agent", "nv-stx-helper", "nv-stxctl"];
const DEB_NAME: &str = "nv-stx-core_0.1.0_arm64.deb";
const OP: &str = "op_01h00000000000000000000000";
const ND: &str = "nd_01h00000000000000000000000";

// ------------------------------------------------------------------------------------------------- the artifact

fn bin(name: &str, tag: &str) -> Vec<u8> {
    format!("\x7fELF core binary {name} {tag}\n").into_bytes()
}

fn core_deb(tag: &str) -> Vec<u8> {
    let mut entries: Vec<Entry> = BINS
        .iter()
        .map(|n| Entry::File {
            path: format!("{CORE_BIN_DIR}/{n}"),
            mode: EXEC_MODE,
            bytes: bin(n, tag),
        })
        .collect();
    entries.push(Entry::File {
        path: "/usr/lib/systemd/system/nv-stx-agent.service".into(),
        mode: FILE_MODE,
        bytes: b"[Unit]\n".to_vec(),
    });
    entries.push(Entry::Symlink {
        path: "/usr/bin/nv-stxctl".into(),
        target: format!("{CORE_BIN_DIR}/nv-stxctl"),
    });
    deb::build(&DebSpec {
        control: Control {
            package: "nv-stx-core".into(),
            version: "0.1.0".into(),
            architecture: "arm64".into(),
            maintainer: "nv-stx <nv-stx@invalid>".into(),
            section: "admin".into(),
            priority: "optional".into(),
            description: "nv-stx core".into(),
        },
        entries,
        mtime: 1_793_491_200,
    })
    .unwrap()
}

/// The JCS bytes of the verified core manifest whose entrypoints are the `tag` binaries and whose payload is `deb`.
fn manifest(deb: &[u8], tag: &str) -> Vec<u8> {
    let mut files: Vec<_> = BINS
        .iter()
        .map(|n| {
            let b = bin(n, tag);
            json!({"path": format!("bin/{n}"), "size": b.len(), "sha256": hex(&sha256(&b)), "mode": "0555", "encoding": "none"})
        })
        .collect();
    files.push(
        json!({"path": format!("payload/{DEB_NAME}"), "size": deb.len(),
                      "sha256": hex(&sha256(deb)), "mode": "0444", "encoding": "none"}),
    );
    for p in ["share/config.json", "share/sbom.json"] {
        files.push(json!({"path": p, "size": 2, "sha256": hex(&sha256(b"{}")), "mode": "0444", "encoding": "none"}));
    }
    jcs(&json!({
        "schema": "nv-stx.artifact.v1", "artifact_kind": "core", "name": "nv-stx-core", "version": "0.1.0",
        "release_id": "nv-stx-core-0.1.0", "publisher": {"id": "nv-stx", "display": "nv-stx"},
        "execution_class": "core",
        "target": {"triple": "aarch64-unknown-linux-gnu", "cpu_features": [], "glibc_max": "2.35", "kernel_min": "5.15",
                   "os": [], "bsp": [], "cards": []},
        "abi": {},
        "entrypoints": BINS.iter().map(|n| json!({"name": n, "path": format!("bin/{n}"),
                                                  "kind": if *n == "nv-stx-agent" {"service"} else {"tool"}}))
                                  .collect::<Vec<_>>(),
        "files": files, "dependencies": [], "privileges": {},
        "resources": {"memory_bytes": 1, "memlock_bytes": 0, "cpu_milli": 1, "hugepages_2m": 0, "disk_bytes": 0},
        "build": {"source_revision": "0".repeat(40), "source_tree_sha256": "11".repeat(32), "lockfile_sha256": "22".repeat(32),
                  "toolchain_rustc": "rustc 1.98.1", "records": []},
        "config": {"descriptor_path": "share/config.json", "schema_sha256": hex(&sha256(b"{}"))},
        "sbom": {"path": "share/sbom.json", "format": "cyclonedx-json"},
        "license": {"spdx": "LicenseRef-test", "redistribution": false},
        "development_only": false, "security_version": 1, "total_size_bytes": 0
    }))
    .unwrap()
}

/// The request the agent writes for `manifest`, pinned to `artifact`.
fn request(manifest: &[u8], artifact: &ArtifactDigest) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": REQUEST_SCHEMA, "request_id": OP, "node_id": ND, "journal_seq": 7,
        "expected_development_epoch": 1,
        "action": {"verb": "core_update", "upgrade_id": OP, "artifact": artifact.to_string(),
                   "manifest": String::from_utf8(manifest.to_vec()).unwrap()}
    }))
    .unwrap()
}

fn request_name() -> String {
    format!("{OP}.json")
}

/// The host journal's word that authorizes `raw`: the persisted epoch is the request's, and its `journal_seq` names
/// this upgrade's `started` record for this artifact at that epoch (S2.3 task 5).
fn authority_for(raw: &[u8]) -> Authority {
    let req = CoreUpdateRequest::parse(raw).unwrap();
    Authority {
        epoch: req.expected_development_epoch,
        at_seq: Some(CoreUpgradeRecord {
            upgrade_id: req.upgrade_id,
            to_digest: req.artifact.0,
            from_digest: [0; 32],
            expected_core_generation: 0,
            expected_config_generation: 0,
            expected_development_epoch: std::num::NonZeroU64::new(
                req.expected_development_epoch.get(),
            )
            .unwrap(),
            state: StateCode::Started,
            dep_code: None,
            drain: Drain::NotRequired,
            checks: std::array::from_fn(|_| PlanCheckRecord {
                result: CheckResult::Pass,
                detail: None,
            }),
            loaded_digest_after_restart: None,
        }),
    }
}

// ------------------------------------------------------------------------------------------------- a fake host

/// The updater's world in memory: one queued request, the staged files, and everything it did.
#[derive(Default)]
struct Fake {
    queue: Option<(String, Result<Vec<u8>, Refusal>)>,
    staged: BTreeMap<String, Vec<u8>>,
    /// Bytes of a staged file to put in place right after the updater read it (a swap after the read).
    swap_after_read: Option<Vec<u8>>,
    removed_requests: Vec<String>,
    steps: Vec<(Step, Option<String>)>,
    written: Vec<Vec<u8>>,
    install_files_left: usize,
    dpkg_runs: Vec<Vec<u8>>,
    dpkg_status: Option<ChildStatus>,
    restarts: usize,
    /// The host journal's answer (`None`: the journal cannot be read).
    authority: Option<Authority>,
    reload_status: Option<ChildStatus>,
    /// The `systemctl` verbs run, in order.
    systemctl: Vec<&'static str>,
}

impl Fake {
    fn with(deb: &[u8], manifest: &[u8], artifact: &ArtifactDigest) -> Self {
        let raw = request(manifest, artifact);
        let mut f = Self {
            authority: Some(authority_for(&raw)),
            queue: Some((request_name(), Ok(raw))),
            ..Self::default()
        };
        f.staged
            .insert(format!("{artifact}/payload/{DEB_NAME}"), deb.to_vec());
        f
    }

    fn step_names(&self) -> Vec<Step> {
        self.steps.iter().map(|(s, _)| *s).collect()
    }
}

impl Ports for Fake {
    fn take_request(&mut self) -> Result<Option<Taken>, Refusal> {
        // consume first, as the real queue does
        Ok(self.queue.take().map(|(name, bytes)| {
            self.removed_requests.push(name.clone());
            Taken { name, bytes }
        }))
    }

    fn progress(&mut self, _: OperationId) -> Result<UpdaterProgress, Refusal> {
        Ok(UpdaterProgress {
            last_step: self.steps.last().map(|(s, _)| *s),
            ..UpdaterProgress::default()
        })
    }

    fn read_staged(
        &mut self,
        artifact: &ArtifactDigest,
        rel: &str,
        size: u64,
    ) -> Result<Vec<u8>, Refusal> {
        let key = format!("{artifact}/{rel}");
        let mut bytes = self.staged.get(&key).cloned().unwrap_or_default();
        bytes.truncate(usize::try_from(size).unwrap().saturating_add(1));
        if let Some(swap) = self.swap_after_read.take() {
            self.staged.insert(key, swap);
        }
        Ok(bytes)
    }

    fn append_step(&mut self, _: [u8; 16], rec: &UpdaterStepRecord) -> Result<(), Refusal> {
        rec.validate().unwrap();
        self.steps.push((rec.step, rec.dep_code.clone()));
        Ok(())
    }

    fn write_install_file(&mut self, deb: &CheckedCoreDeb) -> Result<InstallFile, Refusal> {
        self.written.push(deb.bytes().to_vec());
        self.install_files_left += 1;
        Ok(InstallFile::for_test(PathBuf::from(format!(
            "/var/lib/nv-stx/core-updater/install/{}.deb",
            self.written.len()
        ))))
    }

    fn remove_install_file(&mut self, _: &InstallFile) {
        self.install_files_left -= 1;
    }

    fn dpkg_install(&mut self, file: &InstallFile) -> Result<ChildStatus, Refusal> {
        assert!(
            file.path()
                .starts_with("/var/lib/nv-stx/core-updater/install")
        );
        // dpkg installs what was written to the root-only file, never what is staged now
        self.dpkg_runs.push(self.written.last().cloned().unwrap());
        Ok(self.dpkg_status.unwrap_or(ChildStatus::Exited(0)))
    }

    fn authority(&mut self, journal_seq: u64) -> Result<Authority, Refusal> {
        assert_eq!(
            journal_seq, 7,
            "the request's journal_seq is the one looked up"
        );
        self.authority
            .clone()
            .ok_or_else(|| Refusal::transient("DEP_HELPER_REFUSED", "host journal: a torn tail"))
    }

    fn daemon_reload(&mut self) -> Result<ChildStatus, Refusal> {
        self.systemctl.push("daemon-reload");
        Ok(self.reload_status.unwrap_or(ChildStatus::Exited(0)))
    }

    fn restart_agent(&mut self) -> Result<ChildStatus, Refusal> {
        self.systemctl.push("restart");
        self.restarts += 1;
        Ok(ChildStatus::Exited(0))
    }
}

/// The core is untouched and the run is fully refused: no dpkg, no restart, `failed` with `code` (when the request
/// parsed), the request removed.
fn assert_refused_untouched(f: &Fake, r: &Refusal, code: &str, recorded: bool) {
    assert_eq!(r.code, code, "{}", r.detail);
    assert_eq!(r.exit(), EX_CONFIG);
    assert!(f.dpkg_runs.is_empty(), "dpkg ran");
    assert_eq!(f.restarts, 0);
    assert!(f.written.is_empty(), "an install file was written");
    assert_eq!(f.removed_requests, [request_name()]);
    if recorded {
        assert_eq!(f.steps, [(Step::Failed, Some(code.to_owned()))]);
    } else {
        assert!(f.steps.is_empty());
    }
}

// ------------------------------------------------------------------------------------------------- the run

/// ALLOW (condition 3): a matching core is installed from the checked bytes and the agent is restarted.
#[test]
fn a_matching_core_installs_and_the_agent_restarts() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let mut f = Fake::with(&deb, &m, &artifact_digest(&m));
    assert_eq!(core_update(&mut f), Ok(Done::Installed));
    assert_eq!(f.dpkg_runs, [deb]);
    assert_eq!(f.restarts, 1);
    assert_eq!(
        f.step_names(),
        [
            Step::Accepted,
            Step::Installing,
            Step::Installed,
            Step::RestartRequested
        ]
    );
    assert_eq!(f.install_files_left, 0, "the install file is removed");
    assert_eq!(f.removed_requests, [request_name()]);
    assert_eq!(
        f.systemctl,
        ["daemon-reload", "restart"],
        "the new core's units load before the restart"
    );
}

// ------------------------------------------------------------------------------------------------- authority (S2.3)

/// DENY (S2.3 task 5, INV-DEP-13): a request whose development epoch is no longer the persisted one (development was
/// disabled or re-entered after the agent queued it) installs nothing, records `failed` with DEP_MODE_EPOCH_STALE.
#[test]
fn a_request_of_a_stale_development_epoch_installs_nothing() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let mut f = Fake::with(&deb, &m, &artifact_digest(&m));
    f.authority.as_mut().unwrap().epoch = DevelopmentEpoch::new(2).unwrap();
    let r = core_update(&mut f).unwrap_err();
    assert_refused_untouched(&f, &r, "DEP_MODE_EPOCH_STALE", true);
    assert!(
        r.detail.contains("is not the persisted epoch 2"),
        "{}",
        r.detail
    );
}

/// DENY: a `journal_seq` that names no `0x8041` record, or one that does not authorize this install (another
/// upgrade, a record that is not `started`, another artifact, another epoch), installs nothing.
#[test]
fn a_journal_seq_that_does_not_authorize_this_install_installs_nothing() {
    type Edit = fn(&mut CoreUpgradeRecord);
    let cases: [(&str, Option<Edit>); 5] = [
        ("names no 0x8041", None),
        (
            "another upgrade",
            Some(|r| r.upgrade_id = "op_01h00000000000000000000009".parse().unwrap()),
        ),
        ("not `started`", Some(|r| r.state = StateCode::Planned)),
        ("another artifact", Some(|r| r.to_digest = [7; 32])),
        (
            "another development epoch",
            Some(|r| r.expected_development_epoch = std::num::NonZeroU64::new(3).unwrap()),
        ),
    ];
    for (what, edit) in cases {
        let deb = core_deb("v1");
        let m = manifest(&deb, "v1");
        let mut f = Fake::with(&deb, &m, &artifact_digest(&m));
        let a = f.authority.as_mut().unwrap();
        match edit {
            None => a.at_seq = None,
            Some(e) => e(a.at_seq.as_mut().unwrap()),
        }
        let r = core_update(&mut f).unwrap_err();
        assert_refused_untouched(&f, &r, "DEP_HELPER_REFUSED", true);
        assert!(r.detail.contains(what), "{what}: {}", r.detail);
    }
}

/// DENY: a host journal that cannot be read refuses (never "no epoch change"), transiently, before any byte is read.
#[test]
fn an_unreadable_host_journal_installs_nothing() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let mut f = Fake::with(&deb, &m, &artifact_digest(&m));
    f.authority = None;
    let r = core_update(&mut f).unwrap_err();
    assert_eq!((r.code, r.exit()), ("DEP_HELPER_REFUSED", EX_SOFTWARE));
    assert!(f.dpkg_runs.is_empty() && f.written.is_empty());
    assert_eq!(f.restarts, 0);
    assert_eq!(
        f.steps,
        [(Step::Failed, Some("DEP_HELPER_REFUSED".to_owned()))]
    );
}

/// A failed `daemon-reload` after the install is an uncertain activation: transient, and the agent is not restarted
/// under unit files systemd has not loaded.
#[test]
fn a_failed_daemon_reload_is_an_uncertain_activation_without_a_restart() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let mut f = Fake::with(&deb, &m, &artifact_digest(&m));
    f.reload_status = Some(ChildStatus::Exited(1));
    let r = core_update(&mut f).unwrap_err();
    assert_eq!(
        (r.code, r.exit()),
        ("DEP_ACTIVATION_UNCERTAIN", EX_SOFTWARE)
    );
    assert_eq!(f.dpkg_runs, [deb]);
    assert_eq!(f.systemctl, ["daemon-reload"]);
    assert_eq!(f.restarts, 0);
}

/// HIGH-1 of the #1323 review: a request delivered again after its upgrade ran (a lost remove, a re-sent file) never
/// runs dpkg or restarts the agent again, and records nothing.
#[test]
fn a_second_run_of_an_upgrade_does_not_reinstall() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let pin = artifact_digest(&m);
    let mut f = Fake::with(&deb, &m, &pin);
    assert_eq!(core_update(&mut f), Ok(Done::Installed));
    let steps = f.steps.clone();
    f.queue = Some((request_name(), Ok(request(&m, &pin))));
    let r = core_update(&mut f).unwrap_err();
    assert_eq!(r.code, "DEP_HELPER_REFUSED", "{}", r.detail);
    assert_eq!((f.dpkg_runs.len(), f.restarts), (1, 1));
    assert_eq!(f.steps, steps, "nothing more is recorded");
}

/// DENY (condition 2): the staged `.deb` swapped after the agent verified the artifact is refused before dpkg.
#[test]
fn a_staged_deb_swapped_after_verification_is_refused() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let mut f = Fake::with(&deb, &m, &artifact_digest(&m));
    // another well-formed core .deb, as an agent-uid process could stage
    f.staged.insert(
        format!("{}/payload/{DEB_NAME}", artifact_digest(&m)),
        core_deb("evil"),
    );
    let r = core_update(&mut f).unwrap_err();
    assert_refused_untouched(&f, &r, "DEP_ARTIFACT_DIGEST_MISMATCH", true);
}

/// Condition 2, the other half: a swap after the updater's one read changes nothing it installs.
#[test]
fn a_swap_after_the_read_does_not_reach_dpkg() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let mut f = Fake::with(&deb, &m, &artifact_digest(&m));
    f.swap_after_read = Some(core_deb("evil"));
    assert_eq!(core_update(&mut f), Ok(Done::Installed));
    assert_eq!(f.dpkg_runs, [deb]);
}

/// DENY (condition 3): a tampered `.deb` (one byte), and a `.deb` that does not match the verified payload.
#[test]
fn a_tampered_or_unmatched_deb_is_refused() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let pin = artifact_digest(&m);
    let mut tampered = deb.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let truncated = deb[..deb.len() - 1].to_vec();
    for bad in [tampered, truncated, Vec::new()] {
        let mut f = Fake::with(&bad, &m, &pin);
        let r = core_update(&mut f).unwrap_err();
        assert_refused_untouched(&f, &r, "DEP_ARTIFACT_DIGEST_MISMATCH", true);
    }
}

/// DENY: a manifest that is not the one the agent verified (its digest is not the pinned artifact).
#[test]
fn a_manifest_that_is_not_the_verified_one_is_refused() {
    let deb = core_deb("evil");
    let m = manifest(&deb, "evil");
    let verified = manifest(&core_deb("v1"), "v1");
    let mut f = Fake::with(&deb, &m, &artifact_digest(&verified));
    let r = core_update(&mut f).unwrap_err();
    assert_refused_untouched(&f, &r, "DEP_ARTIFACT_DIGEST_MISMATCH", true);
}

/// DENY: a request with a field beyond the shape (no flag can ask to skip the check), a misnamed request, and a
/// request file that broke a queue rule: refused before anything is read, and removed.
#[test]
fn a_malformed_misnamed_or_untrusted_request_is_refused_and_removed() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let pin = artifact_digest(&m);
    let mut v: serde_json::Value = serde_json::from_slice(&request(&m, &pin)).unwrap();
    v["action"]["skip_check"] = json!(true);
    let mut f = Fake::with(&deb, &m, &pin);
    f.queue = Some((request_name(), Ok(serde_json::to_vec(&v).unwrap())));
    let r = core_update(&mut f).unwrap_err();
    assert_refused_untouched(&f, &r, "DEP_HELPER_REFUSED", false);

    let mut f = Fake::with(&deb, &m, &pin);
    f.queue = Some(("op_other.json".into(), Ok(request(&m, &pin))));
    let r = core_update(&mut f).unwrap_err();
    assert_eq!(r.code, "DEP_HELPER_REFUSED");
    assert!(f.dpkg_runs.is_empty());
    assert_eq!(f.removed_requests, ["op_other.json"]);

    let mut f = Fake::with(&deb, &m, &pin);
    f.queue = Some((
        request_name(),
        Err(Refusal::refused("DEP_HELPER_REFUSED", "mode 0644")),
    ));
    let r = core_update(&mut f).unwrap_err();
    assert_refused_untouched(&f, &r, "DEP_HELPER_REFUSED", false);
}

/// Operator ruling q78 DENY: an older peer's `helper-request.v1` naming the retired `launch_debugger` verb is refused
/// with its own `ERR_UNSUPPORTED` (never the generic `DEP_HELPER_REFUSED` shape refusal), exit 78, before anything is
/// read or run, and the request is removed. The ALLOW half is `a_matching_core_installs_and_the_agent_restarts`.
#[test]
fn a_retired_launch_debugger_request_is_unsupported() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let pin = artifact_digest(&m);
    let old_peer = serde_json::to_vec(&json!({
        "schema": REQUEST_SCHEMA, "request_id": OP, "node_id": ND, "journal_seq": 7,
        "expected_development_epoch": 1,
        "action": {"verb": "launch_debugger", "target_pid": 4242}
    }))
    .unwrap();
    let mut f = Fake::with(&deb, &m, &pin);
    f.queue = Some((request_name(), Ok(old_peer)));
    let r = core_update(&mut f).unwrap_err();
    assert_refused_untouched(&f, &r, "ERR_UNSUPPORTED", false);
}

/// Fail closed after the boundary: dpkg's failure is `failed`, never `installed`, and the agent is not restarted;
/// dpkg's 2 (lock or database) is transient.
#[test]
fn a_failed_dpkg_is_recorded_and_typed() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    for (status, exit) in [
        (ChildStatus::Exited(1), EX_CONFIG),
        (ChildStatus::Signaled(9), EX_CONFIG),
        (ChildStatus::Exited(2), EX_SOFTWARE),
    ] {
        let mut f = Fake::with(&deb, &m, &artifact_digest(&m));
        f.dpkg_status = Some(status);
        let r = core_update(&mut f).unwrap_err();
        assert_eq!(
            (r.code, r.exit()),
            ("DEP_INSTALL_INCOMPLETE", exit),
            "{status:?}"
        );
        assert_eq!(f.restarts, 0);
        assert_eq!(f.install_files_left, 0);
        assert_eq!(
            f.steps,
            [
                (Step::Accepted, None),
                (Step::Installing, None),
                (Step::Failed, Some("DEP_INSTALL_INCOMPLETE".into()))
            ]
        );
    }
}

#[test]
fn an_empty_queue_is_idle() {
    let mut f = Fake::default();
    assert_eq!(core_update(&mut f), Ok(Done::Idle));
    assert!(f.steps.is_empty() && f.removed_requests.is_empty());
}

// ------------------------------------------------------------------------------------------------- the filesystem

/// A unique directory under `std::env::temp_dir()`, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("nvstx-cu-{name}-{}-{n}", std::process::id()));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }

    fn dir(&self, rel: &str, mode: u32) -> PathBuf {
        let p = self.0.join(rel);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn file(&self, rel: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let p = self.0.join(rel);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    /// The world of a run: the queue, the staged tree and the updater directory, each as production lays it out
    /// (this process's uid and gid stand for root and the agent).
    fn world(name: &str, deb: &[u8], manifest: &[u8]) -> (Self, SystemPorts) {
        let s = Self::new(name);
        let pin = artifact_digest(manifest);
        s.dir("run/nv-stx/updater/queue", 0o770);
        s.dir(
            &format!("var/lib/nv-stx/packages/staged/{pin}/payload"),
            0o750,
        );
        s.dir("var/lib/nv-stx/core-updater", 0o750);
        s.file(
            &format!("var/lib/nv-stx/packages/staged/{pin}/payload/{DEB_NAME}"),
            deb,
            0o640,
        );
        s.file(
            &format!("run/nv-stx/updater/queue/{}", request_name()),
            &request(manifest, &pin),
            0o600,
        );
        let ports = s.ports();
        (s, ports)
    }

    fn ports(&self) -> SystemPorts {
        let md = std::fs::metadata(&self.0).unwrap();
        let root = rustix::fs::open(
            &self.0,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let p = SystemPorts::for_test(
            root,
            self.0.clone(),
            Owners {
                root_uid: md.uid(),
                root_gid: md.gid(),
                agent: AgentIds {
                    uid: md.uid(),
                    gid: md.gid(),
                },
            },
        );
        // the host journal is not touched here: it authorizes the queued request, if one parses
        match std::fs::read(self.0.join("run/nv-stx/updater/queue").join(request_name()))
            .ok()
            .filter(|raw| CoreUpdateRequest::parse(raw).is_ok())
        {
            Some(raw) => p.with_authority(authority_for(&raw)),
            None => p,
        }
    }

    fn queue_is_empty(&self) -> bool {
        std::fs::read_dir(self.0.join("run/nv-stx/updater/queue"))
            .unwrap()
            .next()
            .is_none()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// ALLOW on the real filesystem: the checked bytes go to a fresh 0600 file in a root-only 0700 directory, which is
/// removed after the (test) dpkg; the request is consumed.
#[test]
fn the_install_file_is_root_only_and_holds_the_checked_bytes() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let (s, mut p) = Scratch::world("allow", &deb, &m);
    let pinned =
        nv_stx_package::core_deb::PinnedCoreManifest::open(&m, &artifact_digest(&m)).unwrap();
    let checked = pinned.check(deb.clone()).unwrap();
    let file = p.write_install_file(&checked).unwrap();
    let dir = s.0.join("var/lib/nv-stx/core-updater/install");
    assert_eq!(file.path().parent(), Some(dir.as_path()));
    assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(
        std::fs::metadata(file.path()).unwrap().mode() & 0o7777,
        0o600
    );
    assert_eq!(std::fs::read(file.path()).unwrap(), deb);
    p.remove_install_file(&file);
    assert!(!file.path().exists());
    // the whole run, with the journal and the children stubbed
    let mut p = s.ports();
    assert_eq!(core_update(&mut p), Ok(Done::Installed));
    assert!(s.queue_is_empty());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

/// DENY on the real filesystem: an install directory another process could write, or a symlink in its place, is
/// refused before any file is written.
#[test]
fn an_install_directory_that_is_not_root_only_is_refused() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let checked = nv_stx_package::core_deb::PinnedCoreManifest::open(&m, &artifact_digest(&m))
        .unwrap()
        .check(deb.clone())
        .unwrap();
    let (s, mut p) = Scratch::world("loose", &deb, &m);
    s.dir("var/lib/nv-stx/core-updater/install", 0o755);
    let r = p.write_install_file(&checked).unwrap_err();
    assert_eq!(r.code, "DEP_HELPER_REFUSED", "{}", r.detail);
    assert_eq!(r.exit(), EX_CONFIG);

    let (s, mut p) = Scratch::world("link", &deb, &m);
    let elsewhere = s.dir("elsewhere", 0o700);
    symlink(&elsewhere, s.0.join("var/lib/nv-stx/core-updater/install")).unwrap();
    assert!(p.write_install_file(&checked).is_err());
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
}

/// DENY on the real filesystem: a staged path through a symlink, or a FIFO in the `.deb`'s place, is refused without
/// reading elsewhere or blocking; the run records nothing installed and still consumes the request.
#[test]
fn a_symlinked_or_fifo_staged_deb_is_refused() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let pin = artifact_digest(&m);
    let staged = format!("var/lib/nv-stx/packages/staged/{pin}/payload/{DEB_NAME}");

    let (s, mut p) = Scratch::world("symlink", &deb, &m);
    let real = s.file("real.deb", &deb, 0o644);
    std::fs::remove_file(s.0.join(&staged)).unwrap();
    symlink(&real, s.0.join(&staged)).unwrap();
    let r = core_update(&mut p).unwrap_err();
    assert_eq!(r.code, "DEP_HELPER_REFUSED", "{}", r.detail);
    assert!(s.queue_is_empty());
    assert!(!s.0.join("var/lib/nv-stx/core-updater/install").exists());

    let (s, mut p) = Scratch::world("fifo", &deb, &m);
    std::fs::remove_file(s.0.join(&staged)).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        s.0.join(&staged),
        rustix::fs::FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let r = core_update(&mut p).unwrap_err();
    assert_eq!(r.code, "DEP_HELPER_REFUSED", "{}", r.detail);
    assert!(s.queue_is_empty());
}

/// No `*.json` is ever left in the queue (`PathExistsGlob=…/*.json` cannot loop).
fn no_request_left(s: &Scratch) -> bool {
    std::fs::read_dir(s.0.join("run/nv-stx/updater/queue"))
        .unwrap()
        .all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".json"))
}

/// HIGH-1 of the #1323 review, on the real filesystem: every run consumes the queue before acting, whatever it then
/// does: a request that is not 0600, an untrusted queue directory, untrusted accounts, a `.json` that is a directory,
/// and stray entries. A request still being written (`.json.tmp`) is neither taken nor removed.
#[test]
fn every_run_leaves_no_request_in_the_queue() {
    let deb = core_deb("v1");
    let m = manifest(&deb, "v1");
    let q = |s: &Scratch| s.0.join("run/nv-stx/updater/queue");

    let (s, mut p) = Scratch::world("mode", &deb, &m);
    std::fs::set_permissions(
        q(&s).join(request_name()),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let r = core_update(&mut p).unwrap_err();
    assert_eq!(r.code, "DEP_HELPER_REFUSED", "{}", r.detail);
    assert!(s.queue_is_empty());

    let (s, mut p) = Scratch::world("dir", &deb, &m);
    std::fs::set_permissions(q(&s), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(
        core_update(&mut p).is_err(),
        "an untrusted queue is refused"
    );
    assert!(s.queue_is_empty(), "and still drained");

    let (s, mut p) = Scratch::world("accounts", &deb, &m);
    p.agent = Err(Refusal::refused(
        "DEP_HELPER_REFUSED",
        "/etc/passwd is not trusted",
    ));
    assert!(core_update(&mut p).is_err());
    assert!(s.queue_is_empty());

    let (s, mut p) = Scratch::world("dirjson", &deb, &m);
    std::fs::remove_file(q(&s).join(request_name())).unwrap();
    std::fs::create_dir(q(&s).join("a.json")).unwrap();
    s.file("run/nv-stx/updater/queue/stray", b"x", 0o600);
    assert!(core_update(&mut p).is_err(), "a directory is no request");
    assert!(s.queue_is_empty());

    let (s, mut p) = Scratch::world("tmp", &deb, &m);
    std::fs::rename(
        q(&s).join(request_name()),
        q(&s).join(format!("{}.tmp", request_name())),
    )
    .unwrap();
    assert_eq!(core_update(&mut p), Ok(Done::Idle));
    assert!(no_request_left(&s));
    assert!(
        q(&s).join(format!("{}.tmp", request_name())).exists(),
        "an unfinished request is left to its writer"
    );

    // a second request in the same run is consumed too (one run, one request), and the first is the one acted on
    let (s, mut p) = Scratch::world("two", &deb, &m);
    s.file("run/nv-stx/updater/queue/op_zzz.json", b"{}", 0o600);
    assert_eq!(core_update(&mut p), Ok(Done::Installed));
    assert!(s.queue_is_empty());
}

/// A refusal's stderr line (what journald files under the updater unit; the helper installs no subscriber) carries
/// its code, class, exit status and the detail, so a refusal is diagnosable on the host (S1.2 x86 attempt 4).
#[test]
fn a_refusal_line_carries_the_code_and_the_detail() {
    let detail = ".deb file /usr/lib/systemd/system/x.timer is outside the core's install paths";
    let line = refusal_line(&Refusal::refused("DEP_ARTIFACT_LAYOUT_INVALID", detail));
    assert_eq!(
        line,
        format!(
            "nv-stx-helper core-update: result=refused code=DEP_ARTIFACT_LAYOUT_INVALID transient=false \
             exit={EX_CONFIG} detail={detail}"
        )
    );
    let line = refusal_line(&Refusal::transient(
        "DEP_HELPER_FAILED",
        "dpkg ran out of time",
    ));
    assert!(
        line.contains(&format!(
            "transient=true exit={EX_SOFTWARE} detail=dpkg ran out of time"
        )),
        "{line}"
    );
}
