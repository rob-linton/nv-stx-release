//! CT-DEP-40 and CT-DEP-34 (unit half, S1.7 PR-1): `drain-queue`'s `InstallRelease` and `ActivateGeneration` in a
//! temporary root laid out as a card, owners this process's uid and gid. Every DENY is paired with a PRESERVE on the
//! same fixture. The manifest is built here by hand as JCS, its file digests are known-answer SHA-256 constants (not
//! the writer's), and the oracle of an activation is the independent reader `release::admitted_release`, keyed by
//! entrypoint names written out here rather than read from the writer's table.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // tests; SEAM-01 §3.11

use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_package::digest::hex;
use nv_stx_package::json::jcs;
use nv_stx_package::{ArtifactDigest, artifact_digest, sha256};
use rustix::fs::{Mode, OFlags};
use serde_json::{Value, json};

use super::{Failpoint, InstallPorts, NoFailpoints, Owners};
use crate::accounts::AgentIds;
use crate::prepare::ChildStatus;
use crate::queue::Refusal;
use crate::release::{CARD_STATE, ReleaseRoot};
use crate::unit_control::{Call, Done, Host, JournalSource, Systemctl, drain_queue_with};
use nv_stx_types::generation::DevelopmentEpoch;

const ND: &str = "nd_01h00000000000000000000000";

/// The entrypoint bytes and their SHA-256, a published known answer (FIPS 180-2 "abc"), not computed by the writer.
const EXE: &[u8] = b"abc";
const EXE_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// The reader's keys, spelled out (the oracle does not read `INTERIM_PROVIDER_ENTRYPOINTS`).
const CP023: (&str, &str) = ("cp-023", "nv-stx-cp-023-admin");
const CP020: (&str, &str) = ("cp-020", "nv-stx-cp-020-rack-telemetry");
const CP006: (&str, &str) = ("cp-006", "nv-stx-cp-006-telemetry-export");

static SEQ: AtomicU32 = AtomicU32::new(0);

fn op(n: u32) -> String {
    format!("op_01h{n:0>23}")
}

pub(crate) fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

fn perm(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

pub(crate) struct Bed {
    pub(crate) dir: PathBuf,
    pub(crate) state: PathBuf,
    pub(crate) host: Host,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `/run/nv-stx/helper/{queue,results}`, `/var/lib/nv-stx/{releases,installations,packages/staged}`.
pub(crate) fn bed() -> Bed {
    let dir = std::env::temp_dir().join(format!(
        "inst-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    for (rel, m) in [
        ("run/nv-stx/helper/queue", 0o770),
        ("run/nv-stx/helper/results", 0o770),
        ("var/lib/nv-stx/releases", 0o755),
        ("var/lib/nv-stx/installations", 0o755),
        ("var/lib/nv-stx/packages/staged", 0o750),
    ] {
        std::fs::create_dir_all(dir.join(rel)).unwrap();
        mode(&dir.join(rel), m);
    }
    for p in [
        "",
        "run",
        "run/nv-stx",
        "run/nv-stx/helper",
        "var",
        "var/lib",
        "var/lib/nv-stx",
        "var/lib/nv-stx/packages",
    ] {
        mode(&dir.join(p), 0o755);
    }
    let md = std::fs::metadata(dir.join("run/nv-stx/helper/queue")).unwrap();
    let (uid, gid) = (md.uid(), md.gid());
    let root = rustix::fs::open(
        dir.as_path(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    Bed {
        state: dir.join("var/lib/nv-stx"),
        host: Host {
            root,
            root_path: dir.clone(),
            root_uid: uid,
            root_gid: gid,
            agent: Ok(AgentIds { uid, gid }),
        },
        dir,
        uid,
        gid,
    }
}

/// A staged file: path, bytes, manifest mode.
pub(crate) type F = (&'static str, Vec<u8>, &'static str);

pub(crate) fn files(entrypoint: &'static str) -> Vec<F> {
    let bin: &'static str = Box::leak(format!("bin/{entrypoint}").into_boxed_str());
    vec![
        (bin, EXE.to_vec(), "0555"),
        ("share/config.json", b"{}".to_vec(), "0444"),
        ("share/sbom.json", b"{}".to_vec(), "0444"),
        ("lib/deep/data.bin", b"payload bytes".to_vec(), "0444"),
    ]
}

/// The JCS bytes of a manifest of `kind` listing `fs`, with `entrypoint` as its one entrypoint.
pub(crate) fn manifest(kind: &str, class: &str, entrypoint: &str, fs: &[F]) -> Vec<u8> {
    let files: Vec<Value> = fs
        .iter()
        .map(|(p, b, m)| json!({"path": p, "size": b.len(), "sha256": hex(&sha256(b)), "mode": m, "encoding": "none"}))
        .collect();
    jcs(&json!({
        "schema": "nv-stx.artifact.v1", "artifact_kind": kind, "name": entrypoint, "version": "0.1.0",
        "release_id": format!("{entrypoint}-0.1.0"), "publisher": {"id": "nv-stx", "display": "nv-stx"},
        "execution_class": class,
        "target": {"triple": "aarch64-unknown-linux-gnu", "cpu_features": [], "glibc_max": "2.35", "kernel_min": "5.15",
                   "os": [], "bsp": [], "cards": []},
        "abi": {},
        "entrypoints": [{"name": entrypoint, "path": format!("bin/{entrypoint}"), "kind": "service"}],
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

/// Stages `fs` and the manifest the agent would keep, as the agent lays them out (directories 0750, files 0640).
fn stage_as(b: &Bed, m: &[u8], fs: &[F]) -> ArtifactDigest {
    stage_in(&b.state, m, fs)
}

/// [`stage_as`] below the state directory `state` (`<root>/var/lib/nv-stx`), whose `packages/staged/` exists.
pub(crate) fn stage_in(state: &Path, m: &[u8], fs: &[F]) -> ArtifactDigest {
    let d = artifact_digest(m);
    let staged = state.join("packages/staged");
    let tree = staged.join(d.to_string());
    for (p, bytes, _) in fs {
        let f = tree.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, bytes).unwrap();
        mode(&f, 0o640);
    }
    for e in walkdirs(&tree) {
        mode(&e, 0o750);
    }
    let mp = staged.join(format!("{d}.manifest.json"));
    std::fs::write(&mp, m).unwrap();
    mode(&mp, 0o640);
    d
}

fn walkdirs(p: &Path) -> Vec<PathBuf> {
    let mut out = vec![p.to_path_buf()];
    for e in std::fs::read_dir(p).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            out.extend(walkdirs(&e.path()));
        }
    }
    out
}

fn stage(b: &Bed, (_, ep): (&str, &'static str)) -> (ArtifactDigest, Vec<u8>) {
    let fs = files(ep);
    let m = manifest("provider", "product-service-provider", ep, &fs);
    (stage_as(b, &m, &fs), m)
}

fn staged_file(b: &Bed, d: &ArtifactDigest, rel: &str) -> PathBuf {
    b.state.join(format!("packages/staged/{d}/{rel}"))
}

fn release(b: &Bed, d: &ArtifactDigest) -> PathBuf {
    b.state.join(format!("releases/{}", hex(&d.0)))
}

fn tmp(b: &Bed, d: &ArtifactDigest) -> PathBuf {
    b.state.join(format!("releases/.tmp-{}", hex(&d.0)))
}

fn install(d: &ArtifactDigest) -> Value {
    json!({"verb": "install_release", "artifact": d.to_string()})
}

fn activate(inst: &str, d: &ArtifactDigest, generation: u64) -> Value {
    json!({"verb": "activate_generation", "target": {"installation": inst}, "artifact": d.to_string(),
           "generation": generation})
}

fn put(b: &Bed, id: &str, action: &Value) {
    let v = json!({"schema": "nv-stx.helper-request.v1", "request_id": id, "node_id": ND, "journal_seq": 7,
                   "expected_development_epoch": 3, "action": action});
    let p = b.dir.join(format!("run/nv-stx/helper/queue/{id}.json"));
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    mode(&p, 0o600);
}

/// A systemctl that must never run: these verbs call none.
pub(crate) struct NoSystemctl;

impl Systemctl for NoSystemctl {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        panic!("InstallRelease or ActivateGeneration ran systemctl: {call:?}");
    }
}

struct Epoch(u64);

impl JournalSource for Epoch {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Ok(DevelopmentEpoch::new(self.0).unwrap())
    }

    /// These verbs never read the installation records; a call fails the test.
    fn installations(&mut self) -> Result<nv_stx_config::provider_run::Fold, Refusal> {
        panic!("InstallRelease or ActivateGeneration read the 0x8032 records");
    }

    /// An installation's verbs never read the role records; a call fails the test.
    fn role_activations(
        &mut self,
    ) -> Result<std::collections::BTreeMap<u16, nv_stx_config::role_activation::RoleFold>, Refusal>
    {
        panic!(
            "InstallRelease or an installation's ActivateGeneration read the RoleActivation records"
        );
    }
}

/// Panics, as a crash would stop the writer, at exactly one failpoint.
pub(crate) struct CrashAt(pub(crate) Failpoint);

impl InstallPorts for CrashAt {
    fn failpoint(&mut self, at: Failpoint) {
        if at == self.0 {
            panic!("failpoint {at:?}");
        }
    }
}

fn run_with(
    b: &Bed,
    id: &str,
    action: &Value,
    epoch: Option<u64>,
    ports: &mut dyn InstallPorts,
) -> Result<Done, Refusal> {
    put(b, id, action);
    match epoch {
        Some(e) => drain_queue_with(&b.host, &mut NoSystemctl, &mut Epoch(e), ports),
        // the production source (`JournalReader`) on a bed with no host journal: it fails closed
        None => drain_queue_with(
            &b.host,
            &mut NoSystemctl,
            &mut crate::unit_control::JournalReader::new(&b.host),
            ports,
        ),
    }
}

fn run(b: &Bed, id: &str, action: &Value) -> Result<Done, Refusal> {
    run_with(b, id, action, Some(3), &mut NoFailpoints)
}

/// Runs `action` with a crash at `fp`: the run must panic there.
fn crash(b: &Bed, id: &str, action: &Value, fp: Failpoint) {
    let r = catch_unwind(AssertUnwindSafe(|| {
        run_with(b, id, action, Some(3), &mut CrashAt(fp))
    }));
    assert!(r.is_err(), "failpoint {fp:?} was never reached");
}

pub(crate) fn result(b: &Bed, id: &str) -> Value {
    let p = b.dir.join(format!("run/nv-stx/helper/results/{id}.json"));
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

/// A refusal with `code`, recorded in the result, naming `cause`.
fn refused(b: &Bed, id: &str, r: Result<Done, Refusal>, code: &str, cause: &str) {
    let e = r.unwrap_err();
    assert_eq!(e.code, code, "{}", e.detail);
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    let res = result(b, id);
    assert_eq!(res["outcome"], "refused");
    assert_eq!(res["code"], code);
}

fn executed(b: &Bed, id: &str, r: Result<Done, Refusal>) {
    assert_eq!(r, Ok(Done::Executed));
    assert_eq!(result(b, id)["outcome"], "executed");
}

/// The independent reader's answer for `(instance, entrypoint)`.
fn reader(b: &Bed, key: (&str, &str)) -> Result<ArtifactDigest, String> {
    crate::release::admitted_release(
        &ReleaseRoot {
            root: &b.host.root,
            root_path: &b.dir,
            state: &CARD_STATE,
            owner_uid: b.uid,
        },
        key,
    )
}

fn no_release(b: &Bed, d: &ArtifactDigest) {
    assert!(!release(b, d).exists(), "releases/<hex> was created");
    assert!(!tmp(b, d).exists(), "a .tmp- tree was left");
}

fn read_link(b: &Bed, inst: &str) -> Option<String> {
    std::fs::read_link(b.state.join(format!("installations/{inst}/active")))
        .ok()
        .map(|p| p.to_str().unwrap().to_owned())
}

fn generation(b: &Bed, inst: &str) -> Option<String> {
    std::fs::read_to_string(b.state.join(format!("installations/{inst}/generation"))).ok()
}

// ------------------------------------------------------------------------------------------------- InstallRelease

#[test]
fn ct_dep_40_install_release_writes_bin_entrypoint_matching_the_verified_digest() {
    let b = bed();
    let (d, m) = stage(&b, CP023);
    executed(&b, &op(1), run(&b, &op(1), &install(&d)));
    // <hex> is sha256 of the manifest bytes, computed here, and is the artifact the request named
    let want_hex = hex(&sha256(&m));
    assert_eq!(d.to_string(), format!("sha256:{want_hex}"));
    let exe = b.state.join(format!("releases/{want_hex}/bin/{}", CP023.1));
    let md = std::fs::symlink_metadata(&exe).unwrap();
    assert!(
        md.file_type().is_file(),
        "the entrypoint is not a regular file"
    );
    assert_eq!(md.mode() & 0o7777, 0o555);
    assert_eq!(md.uid(), b.uid);
    let bytes = std::fs::read(&exe).unwrap();
    assert_eq!(bytes, EXE);
    // the installed bytes hash to the published known answer, which is the manifest's entry
    assert_eq!(hex(&sha256(&bytes)), EXE_SHA256);
    let mv: Value = serde_json::from_slice(&m).unwrap();
    assert_eq!(mv["files"][0]["path"], format!("bin/{}", CP023.1));
    assert_eq!(mv["files"][0]["sha256"], EXE_SHA256);
    assert!(!tmp(&b, &d).exists());
}

#[test]
fn ct_dep_40_install_then_activate_is_admitted_by_the_independent_reader() {
    for key in [CP023, CP020, CP006] {
        let b = bed();
        let (d, m) = stage(&b, key);
        executed(&b, &op(1), run(&b, &op(1), &install(&d)));
        executed(&b, &op(2), run(&b, &op(2), &activate(key.0, &d, 0)));
        let want: ArtifactDigest = format!("sha256:{}", hex(&sha256(&m))).parse().unwrap();
        assert_eq!(reader(&b, key), Ok(want), "{key:?}");
        assert_eq!(
            read_link(&b, key.0).as_deref(),
            Some(format!("../../releases/{}", hex(&sha256(&m))).as_str())
        );
        assert_eq!(generation(&b, key.0).as_deref(), Some("1\n"));
        if key == CP023 {
            // CP-023's row of the compiled table (the first, whose entrypoint is `CP023`'s)
            let row = &nv_stx_config::bootstrap::INTERIM_PROVIDER_UNITS[0];
            assert_eq!(row.instance, CP023.0);
            assert_eq!(
                crate::unit_control::admitted_release(&b.host, row),
                Ok(want)
            );
        }
    }
}

#[test]
fn ct_dep_40_a_staged_file_changed_after_verification_is_refused() {
    // one byte flipped, then the size grown: the manifest still verifies, the file does not
    for change in [0u8, 1] {
        let b = bed();
        let (d, _) = stage(&b, CP023);
        let f = staged_file(&b, &d, &format!("bin/{}", CP023.1));
        let mut bytes = std::fs::read(&f).unwrap();
        if change == 0 {
            bytes[0] ^= 1;
        } else {
            bytes.push(b'x');
        }
        std::fs::write(&f, &bytes).unwrap();
        refused(
            &b,
            &op(1),
            run(&b, &op(1), &install(&d)),
            "DEP_ARTIFACT_DIGEST_MISMATCH",
            "bin/",
        );
        no_release(&b, &d);
        // PRESERVE: the verified bytes put back install
        std::fs::write(&f, EXE).unwrap();
        executed(&b, &op(2), run(&b, &op(2), &install(&d)));
    }
    // a later file, after earlier files were copied: nothing is left either
    let b = bed();
    let (d, _) = stage(&b, CP023);
    std::fs::write(staged_file(&b, &d, "lib/deep/data.bin"), b"payload bytez").unwrap();
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &install(&d)),
        "DEP_ARTIFACT_DIGEST_MISMATCH",
        "lib/deep/data.bin",
    );
    no_release(&b, &d);
}

#[test]
fn ct_dep_40_a_manifest_not_hashing_to_the_artifact_is_refused() {
    let b = bed();
    let (d, m) = stage(&b, CP023);
    let mp = b.state.join(format!("packages/staged/{d}.manifest.json"));
    // another valid manifest under this artifact's name
    let other = manifest(
        "provider",
        "product-service-provider",
        "nv-stx-cp-023-other",
        &files(CP023.1),
    );
    std::fs::write(&mp, &other).unwrap();
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &install(&d)),
        "DEP_ARTIFACT_DIGEST_MISMATCH",
        "the staged manifest",
    );
    no_release(&b, &d);
    // PRESERVE: the verified manifest installs
    std::fs::write(&mp, &m).unwrap();
    executed(&b, &op(2), run(&b, &op(2), &install(&d)));
}

#[test]
fn ct_dep_40_a_symlink_in_the_staged_tree_is_never_followed() {
    let bin = format!("bin/{}", CP023.1);
    // each target holds exactly the verified bytes, so only the no-follow rule can refuse it
    for case in ["file", "bin dir", "tree", "manifest"] {
        let b = bed();
        let (d, m) = stage(&b, CP023);
        let elsewhere = b.dir.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        match case {
            "file" => {
                let f = staged_file(&b, &d, &bin);
                std::fs::rename(&f, elsewhere.join("exe")).unwrap();
                symlink(elsewhere.join("exe"), &f).unwrap();
            }
            "bin dir" => {
                let dirp = staged_file(&b, &d, "bin");
                std::fs::rename(&dirp, elsewhere.join("bin")).unwrap();
                symlink(elsewhere.join("bin"), &dirp).unwrap();
            }
            "tree" => {
                let t = b.state.join(format!("packages/staged/{d}"));
                std::fs::rename(&t, elsewhere.join("tree")).unwrap();
                symlink(elsewhere.join("tree"), &t).unwrap();
            }
            _ => {
                let mp = b.state.join(format!("packages/staged/{d}.manifest.json"));
                std::fs::write(elsewhere.join("m"), &m).unwrap();
                std::fs::remove_file(&mp).unwrap();
                symlink(elsewhere.join("m"), &mp).unwrap();
            }
        }
        refused(
            &b,
            &op(1),
            run(&b, &op(1), &install(&d)),
            "DEP_HELPER_REFUSED",
            "symlink",
        );
        no_release(&b, &d);
    }
    // PRESERVE: the same tree without a link installs
    let b = bed();
    let (d, _) = stage(&b, CP023);
    executed(&b, &op(1), run(&b, &op(1), &install(&d)));
}

#[test]
fn ct_dep_40_a_fifo_device_hardlink_or_foreign_owner_is_refused() {
    // a FIFO where a listed file should be: refused by its type, never opened (so nothing blocks)
    let b = bed();
    let (d, _) = stage(&b, CP023);
    let f = staged_file(&b, &d, "share/sbom.json");
    std::fs::remove_file(&f).unwrap();
    let dirfd = rustix::fs::open(
        f.parent().unwrap(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    rustix::fs::mknodat(
        &dirfd,
        "sbom.json",
        rustix::fs::FileType::Fifo,
        Mode::from_raw_mode(0o640),
        0,
    )
    .unwrap();
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &install(&d)),
        "DEP_HELPER_REFUSED",
        "not a regular file",
    );
    no_release(&b, &d);
    // a second link to a staged file
    let b = bed();
    let (d, _) = stage(&b, CP023);
    std::fs::hard_link(
        staged_file(&b, &d, "share/sbom.json"),
        b.dir.join("second-link"),
    )
    .unwrap();
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &install(&d)),
        "DEP_HELPER_REFUSED",
        "more than one link",
    );
    no_release(&b, &d);
    std::fs::remove_file(b.dir.join("second-link")).unwrap();
    executed(&b, &op(2), run(&b, &op(2), &install(&d)));
    // oversize: a staged file larger than the manifest says
    let b = bed();
    let (d, _) = stage(&b, CP023);
    std::fs::write(staged_file(&b, &d, "share/sbom.json"), b"{}  ").unwrap();
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &install(&d)),
        "DEP_ARTIFACT_DIGEST_MISMATCH",
        "share/sbom.json",
    );
    no_release(&b, &d);
    // a foreign owner: the staged side is not the agent's (the writer called directly, so the queue's own owner rule
    // does not stop it first)
    let b = bed();
    let (d, _) = stage(&b, CP023);
    let foreign = Owners {
        root_uid: b.uid,
        root_gid: b.gid,
        agent_uid: b.uid.wrapping_add(1),
    };
    let e = super::install_release(&b.host.root, &foreign, &d, &mut NoFailpoints).unwrap_err();
    assert!(e.detail.contains("not the agent"), "{}", e.detail);
    no_release(&b, &d);
    let own = Owners {
        agent_uid: b.uid,
        ..foreign
    };
    assert!(super::install_release(&b.host.root, &own, &d, &mut NoFailpoints).is_ok());
}

#[test]
fn ct_dep_40_unlisted_staged_files_are_never_copied() {
    let b = bed();
    let (d, _) = stage(&b, CP023);
    for extra in ["bin/evil", "extra.txt", "lib/deep/more.bin"] {
        let p = staged_file(&b, &d, extra);
        std::fs::write(&p, b"unlisted").unwrap();
        mode(&p, 0o640);
    }
    executed(&b, &op(1), run(&b, &op(1), &install(&d)));
    for extra in ["bin/evil", "extra.txt", "lib/deep/more.bin"] {
        assert!(!release(&b, &d).join(extra).exists(), "{extra} was copied");
    }
    // PRESERVE: every listed file was
    for (p, bytes, _) in files(CP023.1) {
        assert_eq!(std::fs::read(release(&b, &d).join(p)).unwrap(), bytes);
    }
}

#[test]
fn ct_dep_40_modes_and_owner_come_from_the_manifest() {
    let b = bed();
    let (d, _) = stage(&b, CP023);
    // staged modes the writer must not copy: setuid on the entrypoint, world-writable data
    mode(&staged_file(&b, &d, &format!("bin/{}", CP023.1)), 0o4755);
    mode(&staged_file(&b, &d, "lib/deep/data.bin"), 0o666);
    executed(&b, &op(1), run(&b, &op(1), &install(&d)));
    let r = release(&b, &d);
    for (p, _, m) in files(CP023.1) {
        let want = if m == "0555" { 0o555 } else { 0o444 };
        assert_eq!(perm(&r.join(p)), want, "{p}");
        let md = std::fs::symlink_metadata(r.join(p)).unwrap();
        assert_eq!((md.uid(), md.gid()), (b.uid, b.gid), "{p}");
    }
    for dir in ["", "bin", "share", "lib", "lib/deep"] {
        assert_eq!(perm(&r.join(dir)), 0o755, "{dir:?}");
    }
}

#[test]
fn ct_dep_40_a_rerun_is_idempotent_and_a_duplicate_id_replays() {
    let b = bed();
    let (d, _) = stage(&b, CP023);
    executed(&b, &op(1), run(&b, &op(1), &install(&d)));
    let exe = release(&b, &d).join(format!("bin/{}", CP023.1));
    let ino = std::fs::metadata(&exe).unwrap().ino();
    let first = std::fs::read(
        b.dir
            .join(format!("run/nv-stx/helper/results/{}.json", op(1))),
    )
    .unwrap();
    // a new request for the same artifact: verified in place, nothing rewritten
    executed(&b, &op(2), run(&b, &op(2), &install(&d)));
    assert!(
        result(&b, &op(2))["detail"]
            .as_str()
            .unwrap()
            .contains("already installed")
    );
    assert_eq!(std::fs::metadata(&exe).unwrap().ino(), ino);
    assert_eq!(std::fs::read(&exe).unwrap(), EXE);
    // the first ID again, with the staged tree and manifest gone: a run would be refused, the done ring answers
    std::fs::remove_dir_all(b.state.join(format!("packages/staged/{d}"))).unwrap();
    std::fs::remove_file(b.state.join(format!("packages/staged/{d}.manifest.json"))).unwrap();
    assert_eq!(run(&b, &op(1), &install(&d)), Ok(Done::Duplicate));
    assert_eq!(
        std::fs::read(
            b.dir
                .join(format!("run/nv-stx/helper/results/{}.json", op(1)))
        )
        .unwrap(),
        first
    );
    // PRESERVE: a fresh ID does run, and is refused for the missing tree
    assert!(run(&b, &op(3), &install(&d)).is_err());
    assert_eq!(std::fs::metadata(&exe).unwrap().ino(), ino);
}

#[test]
fn ct_dep_40_a_crash_mid_copy_leaves_no_release_and_the_rerun_completes() {
    for fp in [
        Failpoint::AfterFile(0),
        Failpoint::AfterFile(2),
        Failpoint::BeforeRename,
    ] {
        let b = bed();
        let (d, _) = stage(&b, CP023);
        crash(&b, &op(1), &install(&d), fp);
        assert!(
            !release(&b, &d).exists(),
            "{fp:?}: a partial release is visible"
        );
        assert!(tmp(&b, &d).exists(), "{fp:?}: the crash left no tmp tree");
        // the agent re-delivers: the stale tmp tree is removed and the install completes
        executed(&b, &op(1), run(&b, &op(1), &install(&d)));
        assert!(!tmp(&b, &d).exists(), "{fp:?}");
        for (p, bytes, _) in files(CP023.1) {
            assert_eq!(
                std::fs::read(release(&b, &d).join(p)).unwrap(),
                bytes,
                "{fp:?} {p}"
            );
        }
    }
}

#[test]
fn ct_dep_40_an_existing_differing_release_is_never_overwritten() {
    // releases/<hex> already there with other bytes
    let b = bed();
    let (d, _) = stage(&b, CP023);
    let exe = release(&b, &d).join(format!("bin/{}", CP023.1));
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    std::fs::write(&exe, b"xyz").unwrap();
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &install(&d)),
        "DEP_HELPER_REFUSED",
        "never overwritten",
    );
    assert_eq!(std::fs::read(&exe).unwrap(), b"xyz");
    // an exact release with one planted extra file
    let b = bed();
    let (d, _) = stage(&b, CP023);
    executed(&b, &op(1), run(&b, &op(1), &install(&d)));
    let planted = release(&b, &d).join("bin/planted");
    std::fs::write(&planted, b"p").unwrap();
    refused(
        &b,
        &op(2),
        run(&b, &op(2), &install(&d)),
        "DEP_HELPER_REFUSED",
        "never overwritten",
    );
    assert!(planted.exists());
    // PRESERVE: without the planted file it verifies again
    std::fs::remove_file(&planted).unwrap();
    executed(&b, &op(3), run(&b, &op(3), &install(&d)));
}

// ------------------------------------------------------------- ruling B2: the pinned manifest inside the release tree

/// `releases/<hex>/manifest.json`.
fn release_manifest(b: &Bed, d: &ArtifactDigest) -> PathBuf {
    release(b, d).join("manifest.json")
}

/// ALLOW (nv-stx3's SEAM-19 ruling B2): a provider and a plugin release each carry the exact manifest bytes the agent
/// verified, root 0444, one link, and those bytes hash to the `<hex>` the tree is named by (the oracle is sha256 of the
/// bytes built here, never the writer's). A crash just after the manifest is written, or before the rename, leaves no
/// visible release, and the re-run writes the tree with it.
#[test]
fn b2_the_release_tree_carries_its_pinned_manifest_bytes_root_0444() {
    for (kind, class) in [
        ("provider", "product-service-provider"),
        ("plugin", "processing-worker"),
    ] {
        let b = bed();
        let fs = files(CP023.1);
        let m = manifest(kind, class, CP023.1, &fs);
        let d = stage_as(&b, &m, &fs);
        executed(&b, &op(1), run(&b, &op(1), &install(&d)));
        let mp = release_manifest(&b, &d);
        let bytes = std::fs::read(&mp).unwrap();
        assert_eq!(bytes, m, "{kind}: not the verified manifest bytes");
        assert_eq!(
            format!("sha256:{}", hex(&sha256(&bytes))),
            d.to_string(),
            "{kind}: the bytes do not hash to the tree's name"
        );
        let md = std::fs::symlink_metadata(&mp).unwrap();
        assert!(md.file_type().is_file(), "{kind}");
        assert_eq!(md.mode() & 0o7777, 0o444, "{kind}");
        assert_eq!(
            (md.uid(), md.gid(), md.nlink()),
            (b.uid, b.gid, 1),
            "{kind}"
        );
    }
    for fp in [Failpoint::AfterManifest, Failpoint::BeforeRename] {
        let b = bed();
        let (d, m) = stage(&b, CP023);
        crash(&b, &op(1), &install(&d), fp);
        assert!(!release(&b, &d).exists(), "{fp:?}: a release is visible");
        executed(&b, &op(1), run(&b, &op(1), &install(&d)));
        assert_eq!(
            std::fs::read(release_manifest(&b, &d)).unwrap(),
            m,
            "{fp:?}"
        );
    }
}

/// DENY: a manifest whose `files[]` lists `manifest.json` (any bytes) is refused with the typed
/// `DEP_ARTIFACT_LAYOUT_INVALID` and nothing is installed; PRESERVE: the same release without that entry installs.
#[test]
fn b2_a_manifest_listing_manifest_json_is_refused_typed() {
    let b = bed();
    let mut fs = files(CP023.1);
    fs.push(("manifest.json", b"{}".to_vec(), "0444"));
    let m = manifest("plugin", "processing-worker", CP023.1, &fs);
    let d = stage_as(&b, &m, &fs);
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &install(&d)),
        "DEP_ARTIFACT_LAYOUT_INVALID",
        "manifest.json",
    );
    no_release(&b, &d);
    let fs = files(CP023.1);
    let m = manifest("plugin", "processing-worker", CP023.1, &fs);
    let d = stage_as(&b, &m, &fs);
    executed(&b, &op(2), run(&b, &op(2), &install(&d)));
    assert_eq!(std::fs::read(release_manifest(&b, &d)).unwrap(), m);
}

/// A re-run verifies the tree's manifest.json: the exact bytes are Executed in place; other bytes (same size and mode),
/// another mode, or a second link are refused and never overwritten; a tree installed before the rule (no
/// manifest.json) still verifies and stays as it is (nothing is written after the release is visible).
#[test]
fn b2_a_rerun_verifies_the_manifest_and_never_rewrites_it() {
    let b = bed();
    let (d, m) = stage(&b, CP023);
    executed(&b, &op(1), run(&b, &op(1), &install(&d)));
    let mp = release_manifest(&b, &d);
    let ino = std::fs::metadata(&mp).unwrap().ino();
    // ALLOW: the idempotent re-run
    executed(&b, &op(2), run(&b, &op(2), &install(&d)));
    assert!(
        result(&b, &op(2))["detail"]
            .as_str()
            .unwrap()
            .contains("already installed")
    );
    assert_eq!(std::fs::metadata(&mp).unwrap().ino(), ino);
    // DENY: one byte changed, size and mode kept
    let mut tampered = m.clone();
    let last = tampered.len() - 2;
    tampered[last] ^= 0x01;
    mode(&mp, 0o644);
    std::fs::write(&mp, &tampered).unwrap();
    mode(&mp, 0o444);
    refused(
        &b,
        &op(3),
        run(&b, &op(3), &install(&d)),
        "DEP_HELPER_REFUSED",
        "never overwritten",
    );
    assert_eq!(std::fs::read(&mp).unwrap(), tampered, "it was overwritten");
    // DENY: the right bytes with a writable mode
    mode(&mp, 0o644);
    std::fs::write(&mp, &m).unwrap();
    refused(
        &b,
        &op(4),
        run(&b, &op(4), &install(&d)),
        "DEP_HELPER_REFUSED",
        "never overwritten",
    );
    // PRESERVE: the exact bytes and mode back verify again
    mode(&mp, 0o444);
    executed(&b, &op(5), run(&b, &op(5), &install(&d)));
    // a pre-rule tree: no manifest.json is accepted as it is and not written now
    mode(&mp, 0o644);
    std::fs::remove_file(&mp).unwrap();
    executed(&b, &op(6), run(&b, &op(6), &install(&d)));
    assert!(
        !mp.exists(),
        "manifest.json was written into a visible release"
    );
}

#[test]
fn ct_dep_40_core_and_other_kinds_are_refused() {
    let fs = files("nv-stx-agent");
    // data-service left this list for PRESERVE with storage admission PR2 (InstallRelease takes it, inertly);
    // management-service, still refused, takes its place
    for (kind, class) in [
        ("core", "core"),
        ("management-service", "management-service"),
        ("profile", "profile"),
    ] {
        let b = bed();
        let m = manifest(kind, class, "nv-stx-agent", &fs);
        let d = stage_as(&b, &m, &fs);
        refused(
            &b,
            &op(1),
            run(&b, &op(1), &install(&d)),
            "DEP_HELPER_REFUSED",
            "provider and plugin only",
        );
        no_release(&b, &d);
    }
    // PRESERVE: provider, plugin and (storage admission PR2) data-service install
    for (kind, class) in [
        ("provider", "product-service-provider"),
        ("plugin", "processing-worker"),
        ("data-service", "data-service"),
    ] {
        let b = bed();
        let m = manifest(kind, class, "nv-stx-agent", &fs);
        let d = stage_as(&b, &m, &fs);
        executed(&b, &op(1), run(&b, &op(1), &install(&d)));
    }
}

#[test]
fn ct_dep_40_a_stale_epoch_is_refused_and_production_fails_closed() {
    // InstallRelease
    let b = bed();
    let (d, _) = stage(&b, CP023);
    let r = run_with(&b, &op(1), &install(&d), Some(4), &mut NoFailpoints);
    refused(&b, &op(1), r, "DEP_MODE_EPOCH_STALE", "persisted epoch 4");
    no_release(&b, &d);
    let r = run_with(&b, &op(2), &install(&d), None, &mut NoFailpoints);
    refused(
        &b,
        &op(2),
        r,
        "DEP_HELPER_REFUSED",
        "persisted development epoch is unknown",
    );
    no_release(&b, &d);
    executed(&b, &op(3), run(&b, &op(3), &install(&d)));
    // ActivateGeneration
    let r = run_with(
        &b,
        &op(4),
        &activate("cp-023", &d, 0),
        Some(4),
        &mut NoFailpoints,
    );
    refused(&b, &op(4), r, "DEP_MODE_EPOCH_STALE", "persisted epoch 4");
    let r = run_with(
        &b,
        &op(5),
        &activate("cp-023", &d, 0),
        None,
        &mut NoFailpoints,
    );
    refused(
        &b,
        &op(5),
        r,
        "DEP_HELPER_REFUSED",
        "persisted development epoch is unknown",
    );
    assert_eq!(read_link(&b, "cp-023"), None);
    assert_eq!(generation(&b, "cp-023"), None);
    // PRESERVE: the current epoch activates
    executed(&b, &op(6), run(&b, &op(6), &activate("cp-023", &d, 0)));
}

// --------------------------------------------------------------------------------------------- ActivateGeneration

/// A bed with `d` installed and, when `active`, activated at generation 1.
fn installed(active: bool) -> (Bed, ArtifactDigest) {
    let b = bed();
    let (d, _) = stage(&b, CP023);
    executed(&b, &op(90), run(&b, &op(90), &install(&d)));
    if active {
        executed(&b, &op(91), run(&b, &op(91), &activate("cp-023", &d, 0)));
    }
    (b, d)
}

/// A second release B of CP-023 (other entrypoint bytes, so another digest), installed.
fn second(b: &Bed) -> ArtifactDigest {
    let mut fs = files(CP023.1);
    fs[3].1 = b"other payload".to_vec();
    let m = manifest("provider", "product-service-provider", CP023.1, &fs);
    let d = stage_as(b, &m, &fs);
    executed(b, &op(92), run(b, &op(92), &install(&d)));
    d
}

#[test]
fn ct_dep_40_first_activation_links_and_writes_generation_1() {
    let (b, d) = installed(false);
    assert!(!b.state.join("installations/cp-023").exists());
    executed(&b, &op(1), run(&b, &op(1), &activate("cp-023", &d, 0)));
    let inst = b.state.join("installations/cp-023");
    assert_eq!(perm(&inst), 0o755);
    assert_eq!(
        read_link(&b, "cp-023"),
        Some(format!("../../releases/{}", hex(&d.0)))
    );
    assert_eq!(generation(&b, "cp-023").as_deref(), Some("1\n"));
    assert_eq!(perm(&inst.join("generation")), 0o444);
    assert!(!inst.join("active.tmp").exists());
    assert_eq!(reader(&b, CP023), Ok(d));
    // the same request again is already done
    executed(&b, &op(2), run(&b, &op(2), &activate("cp-023", &d, 0)));
    assert!(
        result(&b, &op(2))["detail"]
            .as_str()
            .unwrap()
            .contains("already active")
    );
    assert_eq!(generation(&b, "cp-023").as_deref(), Some("1\n"));
}

#[test]
fn ct_dep_40_a_stale_expected_generation_is_refused_link_unchanged() {
    let (b, a) = installed(true);
    let bb = second(&b);
    for (i, stale) in [0u64, 2, 7].into_iter().enumerate() {
        let id = op(10 + u32::try_from(i).unwrap());
        refused(
            &b,
            &id,
            run(&b, &id, &activate("cp-023", &bb, stale)),
            "DEP_GENERATION_CONFLICT",
            "at generation 1",
        );
        assert_eq!(reader(&b, CP023), Ok(a));
        assert_eq!(generation(&b, "cp-023").as_deref(), Some("1\n"));
    }
    // PRESERVE: the current generation moves to B at 2
    executed(&b, &op(20), run(&b, &op(20), &activate("cp-023", &bb, 1)));
    assert_eq!(reader(&b, CP023), Ok(bb));
    assert_eq!(generation(&b, "cp-023").as_deref(), Some("2\n"));
}

#[test]
fn ct_dep_34_a_crash_at_every_activation_step_reads_old_or_new_never_mixed() {
    for fp in [
        Failpoint::AfterTmpLink,
        Failpoint::AfterLinkRename,
        Failpoint::BeforeGeneration,
    ] {
        let (b, a) = installed(true);
        let bb = second(&b);
        crash(&b, &op(1), &activate("cp-023", &bb, 1), fp);
        let seen = reader(&b, CP023);
        assert!(
            seen == Ok(a) || seen == Ok(bb),
            "{fp:?}: the reader saw {seen:?}"
        );
        // the agent re-delivers with the same expected generation: it converges on B at 2
        executed(&b, &op(1), run(&b, &op(1), &activate("cp-023", &bb, 1)));
        assert_eq!(reader(&b, CP023), Ok(bb), "{fp:?}");
        assert_eq!(generation(&b, "cp-023").as_deref(), Some("2\n"), "{fp:?}");
    }
    // a first activation crashed after the link: no generation file yet; the re-run with 0 finishes it
    let (b, a) = installed(false);
    crash(
        &b,
        &op(1),
        &activate("cp-023", &a, 0),
        Failpoint::BeforeGeneration,
    );
    assert_eq!(reader(&b, CP023), Ok(a));
    assert_eq!(generation(&b, "cp-023"), None);
    executed(&b, &op(1), run(&b, &op(1), &activate("cp-023", &a, 0)));
    assert_eq!(generation(&b, "cp-023").as_deref(), Some("1\n"));
}

#[test]
fn ct_dep_40_a_target_off_the_closed_list_or_path_like_is_refused() {
    let (b, d) = installed(false);
    for (i, t) in [
        json!({"installation": "cp-099"}),
        json!({"installation": "../x"}),
        json!({"installation": "../../releases"}),
        json!({"role": "roles"}),
        json!({"installation": "roles"}),
    ]
    .into_iter()
    .enumerate()
    {
        let id = op(30 + u32::try_from(i).unwrap());
        let mut a = activate("cp-023", &d, 0);
        a["target"] = t;
        assert!(run(&b, &id, &a).is_err());
        // refused at the parse: no result, nothing created
        assert!(
            !b.dir
                .join(format!("run/nv-stx/helper/results/{id}.json"))
                .exists()
        );
        assert_eq!(
            std::fs::read_dir(b.state.join("installations"))
                .unwrap()
                .count(),
            0
        );
    }
    assert!(!b.state.join("x").exists() && !b.state.join("roles").exists());
    // PRESERVE: a listed installation activates
    executed(&b, &op(40), run(&b, &op(40), &activate("cp-023", &d, 0)));
}

#[test]
fn ct_dep_40_an_uninstalled_or_entrypointless_release_is_refused() {
    // staged and verified, never installed
    let b = bed();
    let (d, _) = stage(&b, CP023);
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &activate("cp-023", &d, 0)),
        "DEP_HELPER_REFUSED",
        "is not installed",
    );
    assert_eq!(read_link(&b, "cp-023"), None);
    // installed, but the release carries CP-020's entrypoint, not CP-023's
    let (d20, _) = stage(&b, CP020);
    executed(&b, &op(2), run(&b, &op(2), &install(&d20)));
    refused(
        &b,
        &op(3),
        run(&b, &op(3), &activate("cp-023", &d20, 0)),
        "DEP_HELPER_REFUSED",
        "no 0555 entrypoint bin/nv-stx-cp-023-admin",
    );
    assert_eq!(read_link(&b, "cp-023"), None);
    // installed, then changed under releases/: not the verified release any more
    executed(&b, &op(4), run(&b, &op(4), &install(&d)));
    let data = release(&b, &d).join("lib/deep/data.bin");
    mode(&data, 0o644);
    std::fs::write(&data, b"payload bytez").unwrap();
    mode(&data, 0o444);
    refused(
        &b,
        &op(5),
        run(&b, &op(5), &activate("cp-023", &d, 0)),
        "DEP_HELPER_REFUSED",
        "not the verified release",
    );
    assert_eq!(read_link(&b, "cp-023"), None);
    // PRESERVE: the right release for the right instance activates
    executed(&b, &op(6), run(&b, &op(6), &activate("cp-020", &d20, 0)));
    assert_eq!(reader(&b, CP020), Ok(d20));
}

#[test]
fn ct_dep_40_a_planted_active_tmp_or_symlinked_instance_dir_is_not_followed() {
    // active.tmp planted as a symlink to a victim: the link itself is removed, the victim is untouched
    let (b, d) = installed(false);
    let inst = b.state.join("installations/cp-023");
    std::fs::create_dir(&inst).unwrap();
    mode(&inst, 0o755);
    let victim = b.dir.join("victim");
    std::fs::write(&victim, b"victim").unwrap();
    symlink(&victim, inst.join("active.tmp")).unwrap();
    executed(&b, &op(1), run(&b, &op(1), &activate("cp-023", &d, 0)));
    assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
    assert_eq!(reader(&b, CP023), Ok(d));
    // active.tmp planted as a directory: refused, no link
    let (b, d) = installed(false);
    let inst = b.state.join("installations/cp-023");
    std::fs::create_dir_all(inst.join("active.tmp")).unwrap();
    mode(&inst, 0o755);
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &activate("cp-023", &d, 0)),
        "DEP_HELPER_REFUSED",
        "active.tmp",
    );
    assert_eq!(read_link(&b, "cp-023"), None);
    // the instance directory a symlink to elsewhere: refused, nothing written there
    let (b, d) = installed(false);
    let elsewhere = b.dir.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    mode(&elsewhere, 0o755);
    symlink(&elsewhere, b.state.join("installations/cp-023")).unwrap();
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &activate("cp-023", &d, 0)),
        "DEP_HELPER_REFUSED",
        "without a symlink",
    );
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    // a generation file that is a symlink: refused, never read through
    let (b, d) = installed(true);
    let g = b.state.join("installations/cp-023/generation");
    std::fs::remove_file(&g).unwrap();
    let fake = b.dir.join("fake-generation");
    std::fs::write(&fake, b"1\n").unwrap();
    symlink(&fake, &g).unwrap();
    let bb = second(&b);
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &activate("cp-023", &bb, 1)),
        "DEP_HELPER_REFUSED",
        "generation file",
    );
    assert_eq!(reader(&b, CP023), Ok(d));
}

/// Nothing under `installations/<inst>/` changed: the link text and the generation text are as given.
fn unchanged(b: &Bed, inst: &str, link: Option<&str>, generation_text: Option<&str>) {
    assert_eq!(read_link(b, inst).as_deref(), link);
    assert_eq!(generation(b, inst).as_deref(), generation_text);
    assert!(
        !b.state
            .join(format!("installations/{inst}/active.tmp"))
            .exists()
    );
}

#[test]
fn ct_dep_40_a_plugin_release_is_never_activated_as_a_provider() {
    // a plugin (and a provider-kind release with a worker class) carrying bin/nv-stx-cp-023-admin installs (Q7) but
    // is never linked as installation cp-023 (SEAM-16 INV-EXT-01)
    for (kind, class) in [
        ("plugin", "processing-worker"),
        ("provider", "processing-worker"),
    ] {
        let b = bed();
        let fs = files(CP023.1);
        let m = manifest(kind, class, CP023.1, &fs);
        let d = stage_as(&b, &m, &fs);
        executed(&b, &op(1), run(&b, &op(1), &install(&d)));
        refused(
            &b,
            &op(2),
            run(&b, &op(2), &activate("cp-023", &d, 0)),
            "DEP_HELPER_REFUSED",
            "provider kind and class only",
        );
        assert!(
            !b.state.join("installations/cp-023").exists(),
            "{kind}/{class}: the installation directory was created"
        );
        assert!(reader(&b, CP023).is_err(), "{kind}/{class} was admitted");
    }
    // PRESERVE: the provider release of the same files activates
    let b = bed();
    let (d, _) = stage(&b, CP023);
    executed(&b, &op(1), run(&b, &op(1), &install(&d)));
    executed(&b, &op(2), run(&b, &op(2), &activate("cp-023", &d, 0)));
    assert_eq!(reader(&b, CP023), Ok(d));
}

/// S2.7 3e B1: a plugin installation is `InstallRelease` alone. ALLOW: the plugin's release is left at
/// `releases/<hex>/` with the manifest's bytes and modes, without reading the `0x8032` records ([`Epoch`] panics if
/// it does) or running systemctl ([`NoSystemctl`]). DENY: no installation directory or active link is created, and
/// nothing is admitted by the independent reader.
#[test]
fn ct_dep_40_a_plugin_install_leaves_its_release_and_nothing_else() {
    let b = bed();
    let fs = files("nv-stx-worker-fixture");
    let m = manifest("plugin", "processing-worker", "nv-stx-worker-fixture", &fs);
    let d = stage_as(&b, &m, &fs);
    executed(&b, &op(1), run(&b, &op(1), &install(&d)));
    let exe = release(&b, &d).join("bin/nv-stx-worker-fixture");
    let md = std::fs::symlink_metadata(&exe).unwrap();
    assert!(
        md.file_type().is_file(),
        "the entrypoint is not a regular file"
    );
    assert_eq!(md.mode() & 0o7777, 0o555);
    assert_eq!(std::fs::read(&exe).unwrap(), EXE);
    assert!(!tmp(&b, &d).exists());
    // DENY: a plugin is never an installation's active release
    assert_eq!(
        std::fs::read_dir(b.state.join("installations"))
            .unwrap()
            .count(),
        0,
        "an installation directory was created"
    );
    assert!(reader(&b, ("cp-023", "nv-stx-worker-fixture")).is_err());
    // the rerun is idempotent: the release stays as it is
    executed(&b, &op(2), run(&b, &op(2), &install(&d)));
    assert_eq!(std::fs::read(&exe).unwrap(), EXE);
}

#[test]
fn ct_dep_40_inconsistent_link_and_generation_states_are_refused_unchanged() {
    // (i) a link with no generation file, pointing at another release than the request's
    let (b, a) = installed(false);
    let bb = second(&b);
    let inst = b.state.join("installations/cp-023");
    std::fs::create_dir(&inst).unwrap();
    mode(&inst, 0o755);
    let to_a = format!("../../releases/{}", hex(&a.0));
    symlink(&to_a, inst.join("active")).unwrap();
    refused(
        &b,
        &op(1),
        run(&b, &op(1), &activate("cp-023", &bb, 0)),
        "DEP_HELPER_REFUSED",
        "without its generation file",
    );
    unchanged(&b, "cp-023", Some(&to_a), None);
    // (ii) a link with no generation file at the requested release, but an expected generation other than 0
    let (b, a) = installed(false);
    let inst = b.state.join("installations/cp-023");
    std::fs::create_dir(&inst).unwrap();
    mode(&inst, 0o755);
    let to_a = format!("../../releases/{}", hex(&a.0));
    symlink(&to_a, inst.join("active")).unwrap();
    for (i, expected) in [1u64, 5].into_iter().enumerate() {
        let id = op(10 + u32::try_from(i).unwrap());
        refused(
            &b,
            &id,
            run(&b, &id, &activate("cp-023", &a, expected)),
            "DEP_HELPER_REFUSED",
            "without its generation file",
        );
        unchanged(&b, "cp-023", Some(&to_a), None);
    }
    // PRESERVE: that state with expected 0 is a crashed first activation, which the re-run finishes
    executed(&b, &op(20), run(&b, &op(20), &activate("cp-023", &a, 0)));
    unchanged(&b, "cp-023", Some(&to_a), Some("1\n"));
    // (iii) a generation file with no link
    let (b, a) = installed(false);
    let inst = b.state.join("installations/cp-023");
    std::fs::create_dir(&inst).unwrap();
    mode(&inst, 0o755);
    std::fs::write(inst.join("generation"), b"1\n").unwrap();
    mode(&inst.join("generation"), 0o444);
    for (i, expected) in [0u64, 1].into_iter().enumerate() {
        let id = op(30 + u32::try_from(i).unwrap());
        refused(
            &b,
            &id,
            run(&b, &id, &activate("cp-023", &a, expected)),
            "DEP_HELPER_REFUSED",
            "without its active link",
        );
        unchanged(&b, "cp-023", None, Some("1\n"));
    }
}

#[test]
fn ct_dep_40_a_release_not_owned_by_root_is_refused() {
    // The bed's root and agent are one uid, so "not root" is modelled as root = uid + 1 over a tree this uid owns:
    // a release owned by anyone but root is never verified, whichever check sees it first.
    let (b, d) = installed(false);
    let m = std::fs::read(b.state.join(format!("packages/staged/{d}.manifest.json"))).unwrap();
    let pinned = nv_stx_package::pinned::PinnedManifest::open(&m, &d).unwrap();
    let exp = super::expect(&pinned).unwrap();
    let rel = rustix::fs::open(
        release(&b, &d).as_path(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let own = Owners {
        root_uid: b.uid,
        root_gid: b.gid,
        agent_uid: b.uid,
    };
    let other = Owners {
        root_uid: b.uid.wrapping_add(1),
        ..own
    };
    // the release directory itself (the top check)
    assert_eq!(
        super::verify_release(&rel, &exp, &other),
        Err("the release directory is not root 0755".to_owned())
    );
    // every entry below it (the walk's check), seen on its own
    let mut seen = 0;
    let e = super::walk(&rel, "", &exp, &other, 0, &mut seen).unwrap_err();
    assert!(e.contains("is not owned by root"), "{e}");
    // the independent reader refuses the same tree for another owner
    let reader_as = |owner: u32| {
        crate::release::admitted_release(
            &ReleaseRoot {
                root: &b.host.root,
                root_path: &b.dir,
                state: &CARD_STATE,
                owner_uid: owner,
            },
            CP023,
        )
    };
    executed(&b, &op(1), run(&b, &op(1), &activate("cp-023", &d, 0)));
    assert!(reader_as(b.uid.wrapping_add(1)).is_err());
    // PRESERVE: the right owner verifies and is admitted
    let mut seen = 0;
    assert_eq!(super::walk(&rel, "", &exp, &own, 0, &mut seen), Ok(()));
    assert_eq!(seen, exp.files.len());
    assert_eq!(super::verify_release(&rel, &exp, &own), Ok(()));
    assert_eq!(reader_as(b.uid), Ok(d));
}

/// The native-dependency InstallRelease and its bind at a dependent's ActivateGeneration (joint ruling, 12 November
/// 2026), on this module's bed.
#[path = "native_dep_tests.rs"]
pub(crate) mod native_dep;

/// A provider release's own `sysusers.d` fragment at InstallRelease (F1; SEAM-19 §3.4), on this module's bed.
#[path = "release_sysusers_tests.rs"]
mod release_sysusers;

/// S4.23 T2 P3: storage's role unit and worker-unit plumbing at InstallRelease (SEAM-19 §3.5), on this module's bed.
#[path = "release_role_files_tests.rs"]
mod release_role_files;
