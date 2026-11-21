//! S4.13 slice 2: storage's half of the shim admission (R34 (3); R-S413-2b conditions 2, 4, 6, 7, 8): the agent's
//! admitted-native document read from the file system, trusted, matched to the configuration and handed to CP-015's
//! `discovery::admitted_artifact`. Nothing is loaded: [`source`] stops at the discovery source, and the shim bytes are
//! arbitrary. The producer half over a real signed `.nvx` is CP-015's `tests/admitted_artifact.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_config::admitted_native::{
    AdmittedNative, FILE_NAME, NativeShim, SHIM_LIBRARY, SHIM_NAME, Sha256Text, Signature,
};
use nv_stx_cp_015_nvidia_transport::discovery::{DEFAULT_DEVICES, NodeMode, SignatureState};
use nv_stx_net::proc_ids::{ProcIdsError, ProcessIds};
use nv_stx_types::ArtifactDigest;

use super::{DocOwner, Held, agent_account_uid, at_activation, document_trusted, source};

const SHIM: &[u8] = b"shim bytes (a test payload, never loaded)\n";
const SELECTED: ArtifactDigest = ArtifactDigest([0x5e; 32]);
const GENERATION: u64 = 4;

fn node() -> nv_stx_types::id::NodeId {
    nv_stx_types::id::NodeId::from_bytes([7; 16]).unwrap()
}

fn sha(b: &[u8]) -> [u8; 32] {
    digest(&SHA256, b).as_ref().try_into().unwrap()
}

struct Bed {
    dir: PathBuf,
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Bed {
    /// A scratch tree: `<dir>/nvidia-shim/r1/lib/libnvstx_nvidia_shim.so.1` (0644) and the role directory `<dir>/role`.
    fn new(tag: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "nvstx-s413-storage-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("role")).unwrap();
        let dir = dir.canonicalize().unwrap();
        let so = dir.join(SHIM_NAME).join("r1").join(SHIM_LIBRARY);
        std::fs::create_dir_all(so.parent().unwrap()).unwrap();
        std::fs::write(&so, SHIM).unwrap();
        std::fs::set_permissions(&so, std::fs::Permissions::from_mode(0o644)).unwrap();
        Self { dir }
    }

    fn root(&self) -> PathBuf {
        self.dir.join(SHIM_NAME)
    }

    fn so(&self) -> PathBuf {
        self.root().join("r1").join(SHIM_LIBRARY)
    }

    fn doc_path(&self) -> PathBuf {
        self.dir.join("role").join(FILE_NAME)
    }

    fn doc(&self, signature: Signature) -> AdmittedNative {
        AdmittedNative::new(
            Sha256Text(SELECTED.0),
            GENERATION,
            NativeShim {
                path: self.so().to_str().unwrap().to_owned(),
                sha256: Sha256Text(sha(SHIM)),
                signature,
                vendor_pins_digest: Sha256Text([0x77; 32]),
            },
        )
    }

    /// Writes `bytes` as the document with permission bits `mode`.
    fn write(&self, bytes: &[u8], mode: u32) {
        let p = self.doc_path();
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The ids of a storage process that does not own the document (the agent wrote it).
    fn ids(&self) -> Result<ProcessIds, ProcIdsError> {
        let owner = std::fs::metadata(self.doc_path())
            .map(|m| m.uid())
            .unwrap_or(0);
        Ok(ProcessIds {
            euid: owner.wrapping_add(1),
            overflow: owner.wrapping_add(2),
        })
    }

    /// The agent's uid as storage resolves it: the account that wrote the document (the test process).
    fn agent(&self) -> Option<u32> {
        std::fs::metadata(self.doc_path()).ok().map(|m| m.uid())
    }

    fn owner(&self) -> DocOwner {
        DocOwner {
            ids: self.ids(),
            agent_uid: self.agent(),
        }
    }

    fn source(&self, mode: NodeMode) -> Result<SignatureState, &'static str> {
        source(
            node(),
            SELECTED,
            GENERATION,
            Some(self.doc_path().as_path()),
            self.owner(),
            mode,
            &self.root(),
        )
        .map(|s| {
            assert_eq!(s.devices, DEFAULT_DEVICES.map(String::from).to_vec());
            s.artifact.signature
        })
    }
}

/// ALLOW (R34 (3)): the agent's document for the selected release and this generation, 0440 and not storage's own,
/// gives a signed shim's discovery source in production, at the document's path and digest (single source).
#[test]
fn s413_a_trusted_document_for_this_launch_admits_a_signed_shim() {
    let b = Bed::new("signed");
    b.write(&b.doc(Signature::Signed).encode().unwrap(), 0o440);
    assert_eq!(b.source(NodeMode::Production), Ok(SignatureState::Signed));
    let src = source(
        node(),
        SELECTED,
        GENERATION,
        Some(b.doc_path().as_path()),
        b.owner(),
        NodeMode::Production,
        &b.root(),
    )
    .unwrap();
    assert_eq!(src.artifact.path, b.so());
    assert_eq!(src.artifact.sha256, sha(SHIM));
    assert_eq!(src.artifact.vendor_pins_digest, [0x77; 32]);
}

/// S4.13 task 5: the document's RDMA claims become the source's SEAM-26 claims on this node (none without the
/// member); a malformed claim admits nothing.
#[test]
fn s413_the_documents_rdma_claims_are_the_sources_claims() {
    use nv_stx_types::platform::{
        DelegationId, OwnerId, PlatformResourceKind, ResourceId, ResourceOwnerRef, Selector,
    };
    let b = Bed::new("claims");
    let claim = ResourceOwnerRef {
        kind: PlatformResourceKind::NetworkFunction,
        resource: ResourceId {
            node: node(),
            selector: Selector::parse("fn/0000:03:00.0").unwrap(),
        },
        owner: OwnerId::PLATFORM_OS,
        generation: 1,
        delegation: Some((DelegationId(2), 1)),
    };
    let run = |b: &Bed| {
        source(
            node(),
            SELECTED,
            GENERATION,
            Some(b.doc_path().as_path()),
            b.owner(),
            NodeMode::Production,
            &b.root(),
        )
        .map(|s| s.claims)
    };
    b.write(&b.doc(Signature::Signed).encode().unwrap(), 0o440);
    assert_eq!(run(&b), Ok(Vec::new()));
    let doc = b.doc(Signature::Signed).with_rdma_claims([&claim]);
    b.write(&doc.encode().unwrap(), 0o440);
    assert_eq!(run(&b), Ok(vec![claim]));
    let text = String::from_utf8(doc.encode().unwrap())
        .unwrap()
        .replace("fn/0000:03:00.0", "fn/mlx5_0");
    b.write(text.as_bytes(), 0o440);
    assert_eq!(run(&b), Err("document_malformed"));
}

/// ALLOW and DENY (R-S413-2b conditions 2, 7): an unsigned development shim only in development mode.
#[test]
fn s413_an_unsigned_shim_only_in_development_mode() {
    let b = Bed::new("unsigned");
    b.write(
        &b.doc(Signature::UnsignedDevelopment).encode().unwrap(),
        0o440,
    );
    assert_eq!(
        b.source(NodeMode::Development),
        Ok(SignatureState::UnsignedDevelopment)
    );
    assert_eq!(
        b.source(NodeMode::Production),
        Err("unsigned_in_production")
    );
    // an unknown signature value is a malformed document (closed set), never a default
    let text = String::from_utf8(b.doc(Signature::Signed).encode().unwrap()).unwrap();
    b.write(text.replace("\"signed\"", "\"trusted\"").as_bytes(), 0o440);
    assert_eq!(b.source(NodeMode::Development), Err("document_malformed"));
}

/// DENY (R-S413-2b condition 6): a group- or world-writable document (0666, 0460, 0442), one owned by storage's own
/// uid, one owned by the overflow uid and any document while storage's own uid is unmapped are refused; PRESERVE
/// 0440, 0400 and 0444 are trusted.
#[test]
fn s413_an_untrusted_document_admits_nothing() {
    let b = Bed::new("trust");
    let bytes = b.doc(Signature::Signed).encode().unwrap();
    for mode in [0o666, 0o460, 0o442] {
        b.write(&bytes, mode);
        assert_eq!(
            b.source(NodeMode::Production),
            Err("document_group_or_world_writable"),
            "{mode:o}"
        );
    }
    for mode in [0o440, 0o400, 0o444] {
        b.write(&bytes, mode);
        assert!(b.source(NodeMode::Production).is_ok(), "{mode:o}");
    }
    let ids = |euid, overflow| ProcessIds { euid, overflow };
    assert_eq!(document_trusted(0o440, 7, ids(8, 65534), Some(7)), Ok(()));
    assert_eq!(
        document_trusted(0o440, 7, ids(7, 65534), Some(7)),
        Err("document_owned_by_storage")
    );
    assert_eq!(
        document_trusted(0o440, 65534, ids(8, 65534), Some(7)),
        Err("document_owner_unmapped")
    );
    assert_eq!(
        document_trusted(0o440, 7, ids(65534, 65534), Some(7)),
        Err("document_owner_unprovable_unmapped_process")
    );
    // through the file: the process owns the document it is about to trust
    b.write(&bytes, 0o440);
    let owner = std::fs::metadata(b.doc_path()).unwrap().uid();
    assert_eq!(
        source(
            node(),
            SELECTED,
            GENERATION,
            Some(b.doc_path().as_path()),
            DocOwner {
                ids: Ok(ids(owner, owner.wrapping_add(1))),
                agent_uid: Some(owner),
            },
            NodeMode::Production,
            &b.root(),
        )
        .err(),
        Some("document_owned_by_storage")
    );
    assert_eq!(
        source(
            node(),
            SELECTED,
            GENERATION,
            Some(b.doc_path().as_path()),
            DocOwner {
                ids: Err(ProcIdsError::StatusUnreadable),
                agent_uid: Some(owner),
            },
            NodeMode::Production,
            &b.root(),
        )
        .err(),
        Some("process_ids_unreadable")
    );
}

/// DENY (R34 (3); R-S413-2b condition 8): no path, a missing, malformed or symlinked document, another release's
/// document and another configuration generation's are refused; nothing falls back to a default path.
#[test]
fn s413_a_missing_mismatched_or_malformed_document_admits_nothing() {
    let b = Bed::new("mismatch");
    let at = |doc: Option<&Path>, selected, generation| {
        source(
            node(),
            selected,
            generation,
            doc,
            b.owner(),
            NodeMode::Production,
            &b.root(),
        )
        .err()
    };
    assert_eq!(
        at(None, SELECTED, GENERATION),
        Some("document_path_unknown")
    );
    assert_eq!(
        at(Some(b.doc_path().as_path()), SELECTED, GENERATION),
        Some("document_missing")
    );
    b.write(b"{\"schema\":", 0o440);
    assert_eq!(
        at(Some(b.doc_path().as_path()), SELECTED, GENERATION),
        Some("document_malformed")
    );
    b.write(&b.doc(Signature::Signed).encode().unwrap(), 0o440);
    assert_eq!(
        at(
            Some(b.doc_path().as_path()),
            ArtifactDigest([0x5f; 32]),
            GENERATION
        ),
        Some("document_selects_another_release")
    );
    assert_eq!(
        at(Some(b.doc_path().as_path()), SELECTED, GENERATION + 1),
        Some("document_for_another_config_generation")
    );
    assert_eq!(at(Some(b.doc_path().as_path()), SELECTED, GENERATION), None);
    // a symlink in place of the document is never followed
    let link = b.dir.join("role").join("link.json");
    std::os::unix::fs::symlink(b.doc_path(), &link).unwrap();
    assert_eq!(
        at(Some(&link), SELECTED, GENERATION),
        Some("document_unopenable")
    );
}

/// DENY (R-S413-2b condition 4; R34 (3)): a tampered library is refused before anything is loaded, and a document
/// naming a library outside the shim root is refused.
#[test]
fn s413_a_tampered_or_escaping_shim_admits_nothing() {
    let b = Bed::new("tamper");
    b.write(&b.doc(Signature::Signed).encode().unwrap(), 0o440);
    std::fs::write(b.so(), b"other bytes").unwrap();
    assert_eq!(b.source(NodeMode::Production), Err("digest_mismatch"));
    std::fs::write(b.so(), SHIM).unwrap();
    assert!(b.source(NodeMode::Production).is_ok());
    let outside = b.dir.join("elsewhere").join("r1").join(SHIM_LIBRARY);
    std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
    std::fs::write(&outside, SHIM).unwrap();
    let mut d = b.doc(Signature::Signed);
    d.native_shim.path = outside.to_str().unwrap().to_owned();
    b.write(&d.encode().unwrap(), 0o440);
    assert_eq!(b.source(NodeMode::Production), Err("escape"));
}

/// DENY end to end (R34 tests, R32a rule 2): a configuration that selects a shim with no admitted-native document
/// beside it holds Unavailable (no answer: 503 at the agent), never absent; PRESERVE with no selector it is the
/// definite absent answer and the document is never read (a malformed one is ignored).
#[test]
fn s413_a_selector_without_a_document_is_unavailable_not_absent() {
    let b = Bed::new("activation");
    let node = nv_stx_types::id::NodeId::from_bytes([7; 16]).unwrap();
    let mut cfg = crate::config::tests::valid_config("s413-selector");
    cfg.shim_release = Some(SELECTED);
    cfg.generation = GENERATION;
    cfg.admitted_native = Some(b.doc_path());
    let held = at_activation(node, nv_stx_config::devmode::NodeMode::Production, &cfg);
    assert_eq!(*held, Held::Unavailable);
    assert!(held.answer().is_none(), "no answer: the agent answers 503");
    // no selector: absent, whatever lies beside the configuration
    b.write(b"not a document", 0o666);
    cfg.shim_release = None;
    let held = at_activation(node, nv_stx_config::devmode::NodeMode::Production, &cfg);
    assert!(matches!(*held, Held::Absent { .. }), "{held:?}");
}

/// DENY (R-S413-2b condition 6, exact owner; nv-stx6's follow-up): a 0440 document owned by a third account (neither
/// root nor the nvstx-agent account: a provider, a plugin worker, another role) is refused, also when no split agent
/// account exists, and through the file a third owner admits nothing. ALLOW: the agent's uid and root are trusted.
#[test]
fn s413_only_the_agent_or_root_may_own_the_document() {
    let ids = |euid, overflow| ProcessIds { euid, overflow };
    let storage = ids(8, 65534);
    // ALLOW: the agent account's uid, and root
    assert_eq!(document_trusted(0o440, 7, storage, Some(7)), Ok(()));
    assert_eq!(document_trusted(0o440, 0, storage, Some(7)), Ok(()));
    assert_eq!(document_trusted(0o440, 0, storage, None), Ok(()));
    // DENY: a third uid, with and without a split agent account
    assert_eq!(
        document_trusted(0o440, 9, storage, Some(7)),
        Err("document_owner_not_agent_or_root")
    );
    assert_eq!(
        document_trusted(0o440, 7, storage, None),
        Err("document_owner_not_agent_or_root")
    );
    // through the file: the document's owner is not the resolved agent uid, so nothing is admitted
    let b = Bed::new("third-owner");
    b.write(&b.doc(Signature::Signed).encode().unwrap(), 0o440);
    let owner = std::fs::metadata(b.doc_path()).unwrap().uid();
    let third = source(
        node(),
        SELECTED,
        GENERATION,
        Some(b.doc_path().as_path()),
        DocOwner {
            ids: b.ids(),
            agent_uid: Some(owner.wrapping_add(3)),
        },
        NodeMode::Production,
        &b.root(),
    );
    if owner == 0 {
        // root owns every file a root test writes, and root is always trusted
        assert!(third.is_ok());
    } else {
        assert_eq!(third.err(), Some("document_owner_not_agent_or_root"));
    }
    // ALLOW through the file: the same document with the writer as the agent
    assert_eq!(b.source(NodeMode::Production), Ok(SignatureState::Signed));
}

/// The agent uid storage resolves: the nvstx-agent account's, never this process's own, never root, never a guess on a
/// malformed or ambiguous /etc/passwd (each is None: root only).
#[test]
fn s413_the_agent_uid_is_the_nvstx_agent_account_or_none() {
    let pw = "root:x:0:0::/root:/bin/sh\nnvstx-agent:x:991:991::/nonexistent:/usr/sbin/nologin\n\
              nvstx-storage:x:992:992::/nonexistent:/usr/sbin/nologin\n";
    assert_eq!(agent_account_uid(pw, 992), Some(991));
    assert_eq!(agent_account_uid(pw, 991), None);
    assert_eq!(agent_account_uid("root:x:0:0::/root:/bin/sh\n", 992), None);
    assert_eq!(
        agent_account_uid(
            "nvstx-agent:x:991:991::/:/x\nnvstx-agent:x:993:993::/:/x\n",
            992
        ),
        None
    );
    assert_eq!(agent_account_uid("nvstx-agent:x:0:0::/:/x\n", 992), None);
    assert_eq!(agent_account_uid("not a passwd line\n", 992), None);
}

/// S0.9 task 5 (CT-FFI-10; SEAM-19 §3.5): storage creates CP-015's context with the exit policy, and its exit status is
/// one the shipped unit restarts. Oracle: the unit text, a source independent of the constant. DENY: the status is
/// none of the runtime's statuses and not in `RestartPreventExitStatus=`; ALLOW: `Restart=on-failure` restarts it, the
/// unit carries the status's own comment, and `[Unit]` caps a restart storm (`StartLimitIntervalSec`/`StartLimitBurst`).
#[test]
fn ct_ffi_10_storage_exits_on_fail_stop_with_a_status_its_unit_restarts() {
    use nv_stx_cp_015_nvidia_transport::discovery::{FAIL_STOP_EXIT_STATUS, FailStopPolicy};
    use nv_stx_runtime::exit;
    assert_eq!(
        super::ON_FAIL_STOP,
        FailStopPolicy::ExitProcess(FAIL_STOP_EXIT_STATUS)
    );
    let status = FAIL_STOP_EXIT_STATUS;
    assert!(
        ![
            exit::OK,
            exit::USAGE,
            exit::UNAVAILABLE,
            exit::INTERNAL,
            exit::TEMPORARY,
            exit::CONFIG
        ]
        .contains(&status)
    );
    assert!(!exit::NEVER_RESTARTED.contains(&status));

    let unit = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/storage/systemd/nv-stx-storage.service"),
    )
    .expect("harness: the storage unit is not readable (NO DATA)");
    let mut section = "";
    let mut kv: Vec<(&str, &str, &str)> = Vec::new();
    for l in unit.lines().map(str::trim) {
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s;
        } else if let Some((k, v)) = l.split_once('=').filter(|_| !l.starts_with('#')) {
            kv.push((section, k, v));
        }
    }
    let get = |s: &str, k: &str| -> Vec<&str> {
        kv.iter()
            .filter(|(ss, kk, _)| *ss == s && *kk == k)
            .map(|(_, _, v)| *v)
            .collect()
    };
    assert_eq!(get("Service", "Restart"), ["on-failure"]);
    let prevented: Vec<u8> = get("Service", "RestartPreventExitStatus")
        .iter()
        .flat_map(|v| v.split_whitespace())
        .map(|s| s.parse().unwrap())
        .collect();
    assert!(
        !prevented.is_empty(),
        "harness: no RestartPreventExitStatus="
    );
    assert!(!prevented.contains(&status), "{prevented:?}");
    assert!(get("Service", "SuccessExitStatus").is_empty());
    assert!(
        unit.lines()
            .filter(|l| l.trim_start().starts_with('#'))
            .any(|l| l.contains(&status.to_string()) && l.contains("fail-stop")),
        "the unit's one-line comment on the fail-stop status"
    );
    let interval: u32 = get("Unit", "StartLimitIntervalSec")
        .first()
        .expect("StartLimitIntervalSec")
        .parse()
        .unwrap();
    let burst: u32 = get("Unit", "StartLimitBurst")
        .first()
        .expect("StartLimitBurst")
        .parse()
        .unwrap();
    // a storm of restarts RestartSec=5s apart reaches the burst inside the interval, so the unit is left failed
    assert_eq!(get("Service", "RestartSec"), ["5s"]);
    assert!(
        burst >= 2 && u64::from(burst) * 5 < u64::from(interval),
        "{burst} in {interval}s"
    );
}
