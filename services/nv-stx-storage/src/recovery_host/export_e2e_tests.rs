//! S4.18 T5-1: the agent-free `POST N/backups/{ck}/export` end to end, in process. Storage's export handler
//! (`scc_metadata::exports::open`) opens the export, records it for the session and hands the kernel's `Export` to the
//! product's [`BackupRuns`]; the recovery session ([`RecoveryHost`], a real unix socket) carries it to CP-005's REAL
//! provider code (`provider::serve_one`, whose export builder answers it), and the builder's nested host methods run on
//! storage's REAL [`ExportMethods`] (begin, pages, puts, the one signature, the manifest put that closes the export) in
//! front of the checkpoint methods ([`WithExports`]).
//!
//! Scripted: CP-019 (the open's transaction, the ExportRecord, the snapshot pages) and the destination bucket, as the
//! export methods' unit tests script them (`recovery_methods::export::tests::Port`: two pages, one object in the
//! export's own destination bucket that is never exported). CP-019's export transactions are tested in its
//! `backup_export_tests`.
//!
//! Flow: export → 202 `open` → CP-005's builder: BeginExport, ExportRead × 2, the objects, the header, the signed
//! manifest → the kernel closes the export → GET `completed` with the manifest digest and counts → the stored package
//! verifies under storage's leaf as an importer verifies it (`export::verify_package`), its objects decode to the
//! namespace's bytes, and no stored byte is a record's or a key reference's.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use nv_stx_backup::export as xp;
use nv_stx_cp_005_backup::provider::{ProviderConfig, serve_one};
use nv_stx_cp_019_tikv_metadata::backup_export::{ExportFacts, ExportRequest, OpenedExport};
use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::{CheckpointAsk, PolicyAsk};
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_accept::RELEASE;
use nv_stx_errors::ErrorCode;
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_metadata::authority::{MdError, OutboxPosition};
use nv_stx_metadata::records::backup_state::{
    BarrierBody, Checkpoint, CheckpointState, ExportRecord, KIND_FULL,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, ScopeKind, ScopeRef};
use nv_stx_types::NamespaceScope;
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{CommitId, ExportId};

use super::runs::BackupRuns;
use super::*;
use crate::recovery_methods::export::tests::{self as xt, Port};
use crate::recovery_methods::export::{ExportMethods, OpenExports, WithExports};
use crate::scc_metadata::exports::{self, ExportEvent, ExportOps};

type Methods = WithExports<PlannedMethods, Port>;

const NOW_MS: i128 = 1_800_000_000_000;
const RID: [u8; 16] = [0x53; 16];
const WITHIN: Duration = Duration::from_secs(20);

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rhx-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn own_uid(d: &Path) -> u32 {
    std::fs::metadata(d).unwrap().uid()
}

fn clock() -> std::io::Result<nv_stx_kernel_clock::KernelClockReading> {
    Ok(nv_stx_kernel_clock::KernelClockReading {
        realtime_ns: NOW_MS * 1_000_000,
        state: 0,
        status: 0,
        max_error_us: 0,
        est_error_us: 0,
    })
}

/// Scripted CP-019 over the session's own port: the accepted checkpoint, the policy's loopback root, the open writing
/// the port's `Open` ExportRecord under the kernel's export ID, the record read.
struct Ops {
    methods: Arc<Methods>,
}

impl ExportOps for Ops {
    fn admitted(&self) -> bool {
        true
    }
    fn boot_epoch(&self) -> Option<u32> {
        Some(2)
    }
    fn node(&self) -> [u8; 16] {
        [0x4e; 16]
    }
    fn checkpoint(&self, ask: &CheckpointAsk) -> Result<Option<Checkpoint>, ErrorCode> {
        let b = xt::binding();
        Ok(
            (ask.scope == xt::ns() && ask.checkpoint == b.checkpoint).then(|| Checkpoint {
                checkpoint_id: b.checkpoint.as_bytes().to_vec(),
                attempt: vec![0xA7; 16],
                policy_id: b.policy.as_bytes().to_vec(),
                seq: b.seq,
                kind: KIND_FULL,
                base_seq: b.seq,
                barrier: Some(BarrierBody {
                    barrier_ts: b.barrier_ts,
                    partitions: 1,
                    last_order: vec![0],
                }),
                state: CheckpointState::Accepted as i32,
                manifest_digest: Some(vec![0x4d; 32]),
                accepted_commit_ts: Some(7),
                ..Checkpoint::default()
            }),
        )
    }
    fn export_root(&self, ask: &PolicyAsk, export: ExportId) -> Result<Option<String>, ErrorCode> {
        Ok((ask.policy == xt::binding().policy).then(|| format!("loop/nvstx-exp/v1/{export}/")))
    }
    fn open_export(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: nv_stx_errors::Deadline,
        req: ExportRequest<'_>,
        audit: &ExportEvent,
    ) -> Result<(OpenedExport, NamespaceEpoch), MdError> {
        assert_eq!(scope, xt::ns());
        let b = xt::binding();
        let (_, audit_event_id) = audit.draft(
            &ExportFacts {
                export: req.export,
                checkpoint: req.checkpoint,
                seq: b.seq,
                snapshot_ts: xt::SNAPSHOT_TS,
            },
            xp::TRUST_CLASS_TRUSTED_INFRASTRUCTURE,
            1,
        )?;
        // the record CP-019's open writes, under the kernel's export ID and root
        let mut r = self.methods.export.port.record.lock().unwrap();
        let rec = r.as_mut().unwrap();
        rec.export_id = req.export.as_bytes().to_vec();
        rec.export_root = req.export_root.to_owned();
        Ok((
            OpenedExport {
                export: req.export,
                checkpoint: req.checkpoint,
                seq: b.seq,
                barrier_ts: b.barrier_ts,
                snapshot_ts: xt::SNAPSHOT_TS,
                audit: OutboxPosition {
                    partition: 0,
                    commit_order: 1,
                },
                audit_event_id,
                replayed: false,
            },
            b.epoch,
        ))
    }
    fn export_record(
        &self,
        scope: NamespaceScope,
        export: ExportId,
    ) -> Result<Option<ExportRecord>, ErrorCode> {
        let r = self.methods.export.port.record.lock().unwrap().clone();
        Ok(r.filter(|r| scope == xt::ns() && r.export_id.as_slice() == export.as_bytes()))
    }
}

fn request(op: &str, s: NamespaceScope, body: String) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: op.into(),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: s.tenant.as_bytes().to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: s.namespace.as_bytes().to_vec(),
            },
        ],
        body: body.into_bytes(),
        deadline_unix_ms: u64::try_from(NOW_MS).unwrap() + 5_000,
        principal: Some(dispatch::PrincipalContext {
            principal_id: vec![0x5a; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: s.tenant.as_bytes().to_vec(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: vec![0x0c; 16],
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: vec![0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x05],
            binding_digest: vec![0xd2; 32],
            actor_key_digest: vec![0xa8; 32],
        }),
        principal_state_generation: 7,
        ..Default::default()
    }
}

fn get_view(ops: &Ops, ck: &str, xp_text: &str) -> serde_json::Value {
    let mut r = request(
        dispatch::OPERATION_BACKUP_EXPORT_GET,
        xt::ns(),
        format!(r#"{{"checkpoint_id":"{ck}","export_id":"{xp_text}"}}"#),
    );
    r.idempotency = None;
    let a = exports::get(ops, &RID, &r, clock());
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    serde_json::from_slice(&a.body).unwrap()
}

#[test]
fn s418_t51_e2e_the_owners_export_runs_on_cp005_and_its_package_verifies() {
    // storage's real export methods (the scripted port) in front of the checkpoint methods, with storage's leaf
    let (methods, cert) = xt::methods(Port::new());
    let ExportMethods { port, sealer, .. } = methods;
    let registry = Arc::new(OpenExports::default());
    let methods = Arc::new(WithExports {
        base: PlannedMethods,
        export: ExportMethods {
            port,
            sealer,
            exports: Arc::clone(&registry),
        },
    });

    // CP-005's real provider on a temp socket; storage's session to it, attached to the runs as the start does
    let d = tmp("e2e");
    let uid = own_uid(&d);
    let sock = d.join("nvpv.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let provider = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        serve_one(
            &mut c,
            &ProviderConfig {
                release_digest: RELEASE.0,
                host_uid: uid,
                agent_uid: uid.wrapping_add(1),
            },
        );
    });
    let cfg = RecoveryProviderConfig {
        socket: sock.clone(),
        release_digest: RELEASE.0,
        provider_uid: uid,
    };
    let host = RecoveryHost::start_serving(
        Some(&cfg),
        Some(Arc::clone(&methods) as Arc<dyn RecoveryMethods>),
    )
    .expect("a session thread");
    let until = Instant::now() + WITHIN;
    while host.state() != SessionState::Open {
        assert!(Instant::now() < until, "the session never opened");
        std::thread::sleep(Duration::from_millis(10));
    }
    let runs = Arc::new(BackupRuns::default());
    runs.attach(&host);

    // 1. the export: 202 open, held for the session, the kernel's Export sent on the session
    let ops = Ops {
        methods: Arc::clone(&methods),
    };
    let ck = xt::binding().checkpoint.to_text();
    let a = exports::open(
        &ops,
        &registry,
        Some(&*runs),
        &RID,
        &request(
            dispatch::OPERATION_BACKUP_EXPORT,
            xt::ns(),
            format!(r#"{{"checkpoint_id":"{ck}"}}"#),
        ),
        clock(),
        &mut crate::exec::entropy::OsEntropy::new(),
        1_800_000_000_000_000_000,
    );
    assert_eq!(a.status, 202, "{}", String::from_utf8_lossy(&a.body));
    let v: serde_json::Value = serde_json::from_slice(&a.body).unwrap();
    let xp_text = v["export_id"].as_str().unwrap().to_owned();
    let export = ExportId::parse_text(&xp_text).unwrap();
    assert_eq!(
        (&v["state"], &v["checkpoint_id"]),
        (&"open".into(), &ck.as_str().into())
    );

    // 2. CP-005's export builder runs on storage's methods; the manifest put closes the export
    let until = Instant::now() + WITHIN;
    let view = loop {
        let v = get_view(&ops, &ck, &xp_text);
        if v["state"] != "open" {
            break v;
        }
        assert!(Instant::now() < until, "the export never closed");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(view["state"], "completed", "{view}");
    assert_eq!(view["objects"], "2");
    assert_eq!(view["bytes"], (5 + xp::FRAME_MAX + 9).to_string().as_str());
    assert!(
        registry.get(&export).is_none(),
        "a closed export is forgotten"
    );

    // 3. the stored package verifies under storage's leaf, as an importer verifies it
    let root = format!("nvstx-exp/v1/{export}/");
    let stored = methods.export.port.stored.lock().unwrap().clone();
    let pkg = xp::verify_package(
        &stored[&format!("{root}{}", xp::MANIFEST_PATH)],
        &stored[&format!("{root}{}", xp::HEADER_PATH)],
        &leaf_spki(&cert).unwrap(),
    )
    .unwrap();
    assert_eq!(view["manifest_digest"], hex(&pkg.manifest.digest).as_str());
    assert_eq!(pkg.header.export_id, export);
    assert_eq!(pkg.header.snapshot_ts, xt::SNAPSHOT_TS);
    assert_eq!(
        pkg.header.checkpoint_id,
        *xt::binding().checkpoint.as_bytes()
    );
    assert_eq!(pkg.manifest.buckets, ["logs", "photos"]);
    // 4. the objects round-trip byte-equal
    let objects: Vec<(String, Vec<u8>, Vec<u8>)> = pkg
        .manifest
        .entries
        .iter()
        .map(|e| {
            let raw = &stored[&format!("{root}{}", e.path)];
            xp::check_listed(&pkg.manifest, &e.path, raw).unwrap();
            let o = xp::decode_object(raw).unwrap();
            let m = o.meta.clone().unwrap();
            (m.bucket_name, m.key, o.frames.concat())
        })
        .collect();
    assert_eq!(
        objects,
        [
            ("photos".to_string(), b"a.txt".to_vec(), b"hello".to_vec()),
            (
                "logs".to_string(),
                b"b.log".to_vec(),
                vec![0xA5; xp::FRAME_MAX + 9]
            ),
        ]
    );
    // CT-BAK-29 / CT-BAK-15: no stored package byte is a record's or a key reference's
    for bytes in stored.values() {
        for mark in [
            b"NVSTXREC-record-bytes".as_slice(),
            b"KEYREF-wrapped-dek".as_slice(),
        ] {
            assert!(!bytes.windows(mark.len()).any(|w| w == mark));
        }
    }

    drop(host);
    provider.join().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
