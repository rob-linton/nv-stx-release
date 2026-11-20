//! S2.7 3e: the release-tree reader. Each refusal is paired with the installed tree it is a mutation of, which reads.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11

use super::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// A stand-in worker executable's bytes (the reader never executes it; the resolver's tests hash it).
pub(crate) const WORKER: &[u8] = b"\x7fELF nv-stx 3e test worker";

/// The SHA-256 of the JCS bytes of [`scopes`] (the descriptor tests' independent oracle, computed outside Rust).
pub(crate) const SCOPES_DIGEST: &str =
    "5bf3bef28ad41bb7fb5a3bf2f6709eb5ad659bd780ef6ca2fe0d67586be76140";

/// The test's own uid: the owner a scratch tree has.
pub(crate) fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

/// A fresh scratch directory, 0755.
pub(crate) fn scratch(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!(
        "nvstx-3e-{tag}-{}-{n}",
        rustix::process::getpid().as_raw_nonzero()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    d
}

/// A probe-like `bucket_binding` schema (`mode` required), as the descriptor tests use.
fn scopes() -> Value {
    json!([{"scope": "bucket_binding", "schema": {
    "additionalProperties": false, "type": "object", "required": ["mode"],
    "properties": {
        "max_id_len": {"maximum": 256, "minimum": 4, "type": "integer"},
        "mode": {"enum": ["enforce", "observe"], "maxLength": 7, "type": "string"}
    }}}])
}

/// A packed descriptor whose `schema_digest` is its scopes' digest.
pub(crate) fn descriptor() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "descriptor_version": "1", "schema_version": "1",
        "schema_digest": format!("sha256:{SCOPES_DIGEST}"),
        "package_id": "probe", "required_features": [], "fields": [], "callbacks": [],
        "configless": false, "scopes": scopes(),
    }))
    .unwrap()
}

/// A plugin release as the helper installs it: its manifest and its files (path, bytes, mode).
pub(crate) struct Plugin {
    pub(crate) manifest: Value,
    pub(crate) files: Vec<(String, Vec<u8>, u32)>,
}

impl Plugin {
    /// The release of the worker `worker`, with entry `probe` at `bin/probe` and the [`descriptor`].
    pub(crate) fn new(worker: &[u8]) -> Self {
        let d = descriptor();
        Plugin {
            manifest: json!({
                "artifact_kind": "plugin",
                "name": "probe",
                "entrypoints": [{"name": "probe", "path": "bin/probe", "kind": "worker"}],
                "files": [
                    {"path": "bin/probe", "size": worker.len(), "sha256": hex(&sha256(worker)), "mode": "0555"},
                    {"path": "config/descriptor.json", "size": d.len(), "sha256": hex(&sha256(&d)), "mode": "0444"},
                ],
                "config": {"descriptor_path": "config/descriptor.json", "schema_sha256": SCOPES_DIGEST},
                "extension": {"hosting": {"modes": ["sandboxed-worker"], "entry": "probe"}},
            }),
            files: vec![
                ("bin/probe".into(), worker.to_vec(), 0o555),
                ("config/descriptor.json".into(), d, 0o444),
            ],
        }
    }

    /// The manifest's bytes; the release digest is their SHA-256.
    pub(crate) fn manifest_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&self.manifest).unwrap()
    }

    /// Writes the tree under `root` (`<hex>/manifest.json` 0444 and every file, directories 0755) and returns the
    /// release digest.
    pub(crate) fn install(&self, root: &Path) -> [u8; 32] {
        let m = self.manifest_bytes();
        let release = sha256(&m);
        let dir = root.join(hex(&release));
        let put = |rel: &str, bytes: &[u8], mode: u32| {
            let p = dir.join(rel);
            let parent = p.parent().unwrap();
            std::fs::create_dir_all(parent).unwrap();
            let mut d = parent.to_path_buf();
            while d.starts_with(&dir) {
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
                d.pop();
            }
            std::fs::write(&p, bytes).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        put(MANIFEST, &m, 0o444);
        for (path, bytes, mode) in &self.files {
            put(path, bytes, *mode);
        }
        release
    }
}

/// A change made to a release before it is installed.
type Mutate = fn(&mut Plugin);

fn read(root: &Path, release: &[u8; 32]) -> Result<PluginRelease, ErrorCode> {
    ReleaseTree::at(root, me()).plugin(release)
}

/// ALLOW: an installed plugin tree whose manifest hashes to the pin reads: the worker is its `bin/` entry, pinned to
/// its `files[]` digest and to the release, and the descriptor and schema digest are the manifest's.
#[test]
fn s27_3e_an_installed_plugin_release_reads_with_its_worker_and_descriptor() {
    let root = scratch("allow");
    let release = Plugin::new(WORKER).install(&root);
    let r = read(&root, &release).unwrap();
    assert_eq!(r.release, release);
    assert_eq!(r.exe.release, release);
    assert_eq!(r.exe.file_digest, sha256(WORKER));
    assert_eq!(r.exe.path, root.join(hex(&release)).join("bin/probe"));
    assert_eq!(r.descriptor, descriptor());
    assert_eq!(hex(&r.schema_digest), SCOPES_DIGEST);
    // the pinned executable's own check accepts the installed bytes
    assert!(r.exe.open().is_ok());
    // S3.8: a manifest with no capabilities requests none
    assert!(r.capabilities.is_empty());
    let _ = std::fs::remove_dir_all(&root);
    // S3.8: the requested capabilities are the manifest's names, in its order
    let root = scratch("caps");
    let mut p = Plugin::new(WORKER);
    p.manifest["extension"]["capabilities"] = json!([
        {"name": "state.private", "version": "1", "reason": "r"},
        {"name": "log.emit", "version": "1", "reason": "r"},
    ]);
    let release = p.install(&root);
    assert_eq!(
        read(&root, &release).unwrap().capabilities,
        ["state.private", "log.emit"]
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// DENY: a release with no tree here, or a tree with no `manifest.json` (one installed before B2), is not staged on
/// this node: `EXT_PROVIDER_MISSING`.
#[test]
fn s27_3e_a_release_not_on_this_node_is_missing() {
    let root = scratch("missing");
    assert_eq!(read(&root, &[0x42; 32]), Err(ext::EXT_PROVIDER_MISSING));
    let release = Plugin::new(WORKER).install(&root);
    let m = root.join(hex(&release)).join(MANIFEST);
    std::fs::remove_file(&m).unwrap();
    assert_eq!(read(&root, &release), Err(ext::EXT_PROVIDER_MISSING));
    let _ = std::fs::remove_dir_all(&root);
}

/// DENY (B2, storage's half): a `manifest.json` whose SHA-256 is not the release digest is never used, even when the
/// rest of the tree is intact; the ALLOW twin is the same tree with the pinned bytes.
#[test]
fn s27_3e_a_manifest_that_is_not_the_pin_is_refused() {
    let root = scratch("pin");
    let p = Plugin::new(WORKER);
    let release = p.install(&root);
    assert!(read(&root, &release).is_ok());
    let m = root.join(hex(&release)).join(MANIFEST);
    std::fs::set_permissions(&m, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut tampered = p.manifest_bytes();
    tampered.push(b' ');
    std::fs::write(&m, &tampered).unwrap();
    std::fs::set_permissions(&m, std::fs::Permissions::from_mode(0o444)).unwrap();
    assert_eq!(read(&root, &release), Err(ext::EXT_PROVIDER_UNAVAILABLE));
    let _ = std::fs::remove_dir_all(&root);
}

/// DENY: a present tree that breaks a rule is refused `EXT_PROVIDER_UNAVAILABLE`: a symlinked entrypoint, a
/// group-writable release directory, a release that is not a plugin, a descriptor that is not its `files[]` entry, an
/// entrypoint outside `bin/`, and a `hosting.entry` that names no entrypoint.
#[test]
fn s27_3e_a_tree_that_breaks_a_rule_is_refused() {
    // a symlinked entrypoint (the link's target holds the right bytes)
    let root = scratch("symlink");
    let release = Plugin::new(WORKER).install(&root);
    let dir = root.join(hex(&release));
    std::fs::rename(dir.join("bin/probe"), root.join("probe")).unwrap();
    std::os::unix::fs::symlink(root.join("probe"), dir.join("bin/probe")).unwrap();
    assert_eq!(read(&root, &release), Err(ext::EXT_PROVIDER_UNAVAILABLE));
    let _ = std::fs::remove_dir_all(&root);
    // a group-writable release directory
    let root = scratch("mode");
    let release = Plugin::new(WORKER).install(&root);
    let dir = root.join(hex(&release));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(read(&root, &release), Err(ext::EXT_PROVIDER_UNAVAILABLE));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(read(&root, &release).is_ok(), "the restored tree reads");
    let _ = std::fs::remove_dir_all(&root);
    // manifest variants, each installed under its own digest
    let variants: [(&str, Mutate); 6] = [
        ("provider", |p| {
            p.manifest["artifact_kind"] = json!("provider")
        }),
        ("descriptor", |p| p.files[1].1.push(b' ')),
        ("lib", |p| {
            p.manifest["entrypoints"][0]["path"] = json!("lib/probe");
            p.manifest["files"][0]["path"] = json!("lib/probe");
            p.files[0].0 = "lib/probe".into();
        }),
        ("entry", |p| {
            p.manifest["extension"]["hosting"]["entry"] = json!("other")
        }),
        // S3.8: a capability list that cannot be read is refused, never read as "none requested"
        ("caps-shape", |p| {
            p.manifest["extension"]["capabilities"] = json!("state.private")
        }),
        ("caps-name", |p| {
            p.manifest["extension"]["capabilities"] = json!([{"version": "1"}])
        }),
    ];
    for (tag, mutate) in variants {
        let root = scratch(tag);
        let mut p = Plugin::new(WORKER);
        mutate(&mut p);
        let release = p.install(&root);
        assert_eq!(
            read(&root, &release),
            Err(ext::EXT_PROVIDER_UNAVAILABLE),
            "{tag}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// The log lines `f` emits at `info` and above, captured on this thread (the R-FLAKE-1 second dispatcher forced, so the
/// scoped subscriber is asked about every callsite).
pub(crate) fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let log = Log::default();
    let w = log.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let out = tracing::subscriber::with_default(sub, || {
        tracing::callsite::rebuild_interest_cache();
        f()
    });
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// The withdrawal refusal's log line.
pub(crate) const WITHDRAWN_LINE: &str = "releases: the release is withdrawn on this node; refused";

/// A scratch state directory with `releases/` (0755) beneath it, the node's layout ([`ReleaseTree::at_state`]).
pub(crate) fn state_scratch(tag: &str) -> PathBuf {
    let state = scratch(tag);
    let releases = state.join(RELEASES);
    std::fs::create_dir(&releases).unwrap();
    std::fs::set_permissions(&releases, std::fs::Permissions::from_mode(0o755)).unwrap();
    state
}

/// Writes the helper's marker for `release` under the state directory `state`: `releases-withdrawn/` 0755 (made
/// when absent) and `<hex>` as an empty 0444 file.
pub(crate) fn withdraw(state: &Path, release: &[u8; 32]) {
    let dir = state.join(WITHDRAWN_DIR);
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let m = dir.join(hex(release));
    std::fs::write(&m, b"").unwrap();
    std::fs::set_permissions(&m, std::fs::Permissions::from_mode(0o444)).unwrap();
}

/// DENY: a withdrawn release is refused `EXT_PROVIDER_UNAVAILABLE` with one warn; ALLOW: the same tree reads unmarked.
#[test]
fn s16_withdraw_a_marked_release_is_refused_with_one_warn() {
    let state = state_scratch("withdraw-file");
    let release = Plugin::new(WORKER).install(&state.join(RELEASES));
    let other = Plugin::new(b"\x7fELF another worker").install(&state.join(RELEASES));
    let tree = ReleaseTree::at_state(&state, me());
    // ALLOW: not withdrawn (no releases-withdrawn/ at all yet)
    assert!(tree.plugin(&release).is_ok());
    assert_eq!(tree.refuse_withdrawn(&release), Ok(()));
    withdraw(&state, &release);
    let (r, text) = logged(|| tree.plugin(&release).map(|_| ()));
    assert_eq!(r, Err(ext::EXT_PROVIDER_UNAVAILABLE));
    assert_eq!(text.matches(WITHDRAWN_LINE).count(), 1, "{text}");
    assert!(text.contains("WARN"), "{text}");
    assert!(text.contains(&hex(&release)), "{text}");
    assert_eq!(
        tree.refuse_withdrawn(&release),
        Err(ext::EXT_PROVIDER_UNAVAILABLE)
    );
    // ALLOW: another release beside it is untouched
    assert!(tree.plugin(&other).is_ok());
    // ALLOW: the marker gone (a reinstall), the release reads again through the same held descriptors
    std::fs::remove_file(state.join(WITHDRAWN_DIR).join(hex(&release))).unwrap();
    assert!(tree.plugin(&release).is_ok());
    let _ = std::fs::remove_dir_all(&state);
}

/// DENY: a marker that is a directory, a symlink (dangling or not) or a FIFO refuses too: any type, never followed.
#[test]
fn s16_withdraw_a_marker_of_any_type_refuses() {
    for kind in ["dir", "symlink", "dangling", "fifo"] {
        let state = state_scratch(&format!("withdraw-{kind}"));
        let release = Plugin::new(WORKER).install(&state.join(RELEASES));
        let tree = ReleaseTree::at_state(&state, me());
        assert!(
            tree.plugin(&release).is_ok(),
            "{kind}: the unmarked tree reads"
        );
        let dir = state.join(WITHDRAWN_DIR);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let m = dir.join(hex(&release));
        match kind {
            "dir" => std::fs::create_dir(&m).unwrap(),
            "symlink" => std::os::unix::fs::symlink(state.join(RELEASES), &m).unwrap(),
            "dangling" => std::os::unix::fs::symlink(state.join("nowhere"), &m).unwrap(),
            _ => rustix::fs::mknodat(
                rustix::fs::CWD,
                &m,
                FileType::Fifo,
                Mode::from_raw_mode(0o444),
                0,
            )
            .unwrap(),
        }
        let (r, text) = logged(|| tree.plugin(&release).map(|_| ()));
        assert_eq!(r, Err(ext::EXT_PROVIDER_UNAVAILABLE), "{kind}");
        assert_eq!(text.matches(WITHDRAWN_LINE).count(), 1, "{kind}: {text}");
        let _ = std::fs::remove_dir_all(&state);
    }
}

/// DENY: a `releases-withdrawn` that is a symlink, a file or group-writable refuses every release (fail closed).
#[test]
fn s16_withdraw_an_untrusted_markers_directory_refuses_every_release() {
    for kind in ["symlink", "file", "group-writable"] {
        let state = state_scratch(&format!("withdraw-dir-{kind}"));
        let release = Plugin::new(WORKER).install(&state.join(RELEASES));
        let dir = state.join(WITHDRAWN_DIR);
        match kind {
            "symlink" => {
                let elsewhere = state.join("elsewhere");
                std::fs::create_dir(&elsewhere).unwrap();
                std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
                std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
            }
            "file" => std::fs::write(&dir, b"").unwrap(),
            _ => {
                std::fs::create_dir(&dir).unwrap();
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
            }
        }
        let tree = ReleaseTree::at_state(&state, me());
        assert_eq!(
            tree.plugin(&release).map(|_| ()),
            Err(ext::EXT_PROVIDER_UNAVAILABLE),
            "{kind}"
        );
        // ALLOW twin: the directory made right, with no marker in it, the release reads
        let _ = std::fs::remove_file(&dir);
        let _ = std::fs::remove_dir(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            ReleaseTree::at_state(&state, me()).plugin(&release).is_ok(),
            "{kind}"
        );
        let _ = std::fs::remove_dir_all(&state);
    }
}

/// A `releases-withdrawn/` created after the first check (absent at start) is still seen by the next check.
#[test]
fn s16_withdraw_a_markers_directory_made_after_start_is_seen() {
    let state = state_scratch("withdraw-late");
    let release = Plugin::new(WORKER).install(&state.join(RELEASES));
    let tree = ReleaseTree::at_state(&state, me());
    assert_eq!(tree.refuse_withdrawn(&release), Ok(()));
    assert!(tree.withdrawn.get().is_none(), "nothing to hold yet");
    withdraw(&state, &release);
    assert_eq!(
        tree.refuse_withdrawn(&release),
        Err(ext::EXT_PROVIDER_UNAVAILABLE)
    );
    assert!(
        tree.withdrawn.get().is_some(),
        "held from the first check that found it"
    );
    let _ = std::fs::remove_dir_all(&state);
}
