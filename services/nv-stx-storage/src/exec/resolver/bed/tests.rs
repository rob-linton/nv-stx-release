//! s39cp8: the bed resolver over a staged release tree of the real CP-008 worker (built from the checked-in
//! `plugins/cp-008-derived-output`), its real `BedSlots` and the product job port. Local launch, not isolation evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module

use std::sync::Mutex;

use super::*;
use crate::exec::binding_gate::Bound;
use crate::exec::committed_feed::{CommittedEvent, Deliver, Delivery, FeedLease, ResolverDeliver};
use crate::exec::resolver::tests::bound;
use crate::releases::ReleaseStore;
use crate::releases::tests::{Plugin, WORKER, me, scratch, state_scratch};
use nv_stx_extension::broker::job::JobLease;
use nv_stx_metadata::records::destination_grant::{
    ACTION_DERIVED_CREATE, DestinationGrant, GrantState,
};
use nv_stx_types::id::{BucketId, DestinationGrantId};
use serde_json::json;

const GRANT: [u8; 16] = [0xD8; 16];
const BUCKET: [u8; 16] = [0x33; 16];

/// The job's lease as the feed serves it: the one live grant `GRANT` for `BUCKET` under `release`, and the source body.
struct Lease {
    grant: DestinationGrant,
    body: Vec<u8>,
}

impl JobLease for Lease {
    fn heartbeat(&self) -> Result<(), ExtError> {
        Ok(())
    }
    fn checkpoint(&self, _: &[u8]) -> Result<(), ExtError> {
        Ok(())
    }
    fn read_source(&self, offset: u64, len: u32) -> Result<Vec<u8>, ExtError> {
        let start = usize::try_from(offset).unwrap();
        let end = start + usize::try_from(len).unwrap();
        self.body
            .get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or(ExtError::DependencyUnavailable)
    }
}

impl FeedLease for Lease {
    fn destination_grant(
        &self,
        grant: DestinationGrantId,
    ) -> Result<Option<DestinationGrant>, ExtError> {
        Ok(
            (grant.as_bytes().as_slice() == self.grant.grant_id.as_slice())
                .then(|| self.grant.clone()),
        )
    }
    fn fence(&self) -> Result<(), ExtError> {
        Ok(())
    }
}

fn grant_now() -> u64 {
    5_000
}

/// Records the grant each slot's launcher is made with, then launches through the real [`BedSlots`].
struct Recording {
    inner: BedSlots,
    grants: Arc<Mutex<Vec<Vec<String>>>>,
}

impl SlotLaunch for Recording {
    fn launcher(
        &self,
        slot: u32,
        exe: PinnedExecutable,
        capabilities: &[String],
        state: Option<StateGrant>,
    ) -> Result<Box<dyn WorkerLauncher>, ExtError> {
        self.grants.lock().unwrap().push(capabilities.to_vec());
        self.inner.launcher(slot, exe, capabilities, state)
    }
}

/// A bed release state directory `<state>/releases/` holding CP-008 requesting `derived.create` and `source.read`.
fn staged_cp008(tag: &str) -> (PathBuf, [u8; 32]) {
    let (exe, _) =
        crate::exec::tests::put_admit_gate::build_plugin("cp-008-derived-output", "s3-9-cp008");
    // 0755 whatever the umask: a group-writable releases/ is refused
    let state = state_scratch(tag);
    let releases = state.join("releases");
    let mut p = Plugin::new(&std::fs::read(exe).unwrap());
    p.manifest["extension"]["capabilities"] = json!([
        {"name": "derived.create", "version": "1", "reason": "r"},
        {"name": "source.read", "version": "1", "reason": "r"},
    ]);
    let release = p.install(&releases);
    (state, release)
}

/// The `/proc/<pid>/status` line `name`'s fields.
fn status_fields(pid: i32, name: &str) -> Vec<u32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = s
        .lines()
        .find(|l| l.starts_with(&format!("{name}:")))
        .unwrap();
    line[name.len() + 1..]
        .split_whitespace()
        .map(|f| f.parse().unwrap())
        .collect()
}

/// s39cp8, through the bed resolver, its real slots and the product job port (`ResolverDeliver`), with CP-008 staged.
/// - ALLOW: an `object.committed` job of a binding whose field 17 names a live grant stages CP-008's summary at
///   `.nvstx-derived/cp-008/k1/v2.summary.json`, its `sha256` the source body's as aws-lc computes it here (an oracle
///   independent of the plugin).
/// - The worker is a local child of this process running under this process's uid only: every uid of
///   `/proc/<pid>/status` is `getuid()`, and its parent is this process (never systemd, never another uid).
/// - DENY (SEAM-16 INV-EXT-14): the operator also names `log.emit`, which CP-008 does not request: it is not granted;
///   the launcher gets exactly the requested set the operator names.
#[test]
fn s39cp8_a_bed_bound_job_runs_cp008_as_a_local_child_under_the_beds_uid() {
    let (state, release) = staged_cp008("bedres-allow");
    // harness: the staged tree reads (its refusal code otherwise, before anything is launched)
    if let Err(code) = ReleaseTree::bed(&state, me()).plugin(&release) {
        panic!("harness: the staged CP-008 tree is refused: {code:?}");
    }
    let work = scratch("bedres-allow-w");
    let cfg = DevResolverConfig {
        releases: state.clone(),
        scratch: work.clone(),
        capabilities: vec![
            "log.emit".to_owned(),
            "source.read".to_owned(),
            "derived.create".to_owned(),
        ],
    };
    let grants = Arc::new(Mutex::new(Vec::new()));
    let r = Arc::new(with_slots(
        &cfg,
        Arc::new(Recording {
            inner: BedSlots {
                scratch: work.clone(),
            },
            grants: Arc::clone(&grants),
        }),
        None,
        None,
    ));
    let port = ResolverDeliver::new(Arc::clone(&r))
        .unwrap()
        .with_output(128 * 1024, grant_now);
    const SIZE: usize = 70_000;
    let body: Vec<u8> = (0..SIZE)
        .map(|i| u8::try_from((i * 7 + i / 251) % 256).unwrap())
        .collect();
    let oracle: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let binding = Bound {
        output: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
        ..bound(1, 1, release, None)
    };
    let ev = CommittedEvent {
        operation_id: u128::from_be_bytes([0x21; 16]),
        bucket: b"b1".to_vec(),
        key: b"k1".to_vec(),
        size: SIZE as u64,
        content_type: Vec::new(),
        user_metadata: Vec::new(),
        generation: [0x31; 16],
        bucket_id: BucketId::from_bytes(BUCKET).unwrap(),
        binding: Some(Arc::new(binding)),
        namespace: [0x5E; 16],
        invoker: None,
        version_seq: 2,
        version_kind: 2,
    };
    let lease = Lease {
        grant: DestinationGrant {
            grant_id: GRANT.to_vec(),
            bucket: BUCKET.to_vec(),
            release_digest: release.to_vec(),
            binding_id: Vec::new(),
            binding_generation: 0,
            actions: vec![ACTION_DERIVED_CREATE.into()],
            granted_by: vec![0x0A; 16],
            created_ms: 1_000,
            expires_at_ms: 0,
            generation: 1,
            state: u32::from(GrantState::Active.code()),
            revoked_ms: 0,
            source_bucket: Vec::new(),
            grantee: Vec::new(),
        },
        body,
    };
    let (d, outcome, out) = port.deliver_job(&ev, &lease);
    assert_eq!(d, Delivery::Delivered, "{outcome}");
    let out = out.expect("CP-008's summary is staged");
    assert_eq!(out.key, b".nvstx-derived/cp-008/k1/v2.summary.json");
    assert_eq!(out.content_type, b"application/json");
    let summary = String::from_utf8(out.body).unwrap();
    assert!(
        summary.contains(&format!("\"sha256\":\"{oracle}\"")),
        "{summary}"
    );
    assert!(summary.contains(&format!("\"size\":{SIZE}")), "{summary}");
    // the worker: a local child under this process's uid
    let pid = {
        let s = r.state.lock().unwrap();
        assert_eq!(s.entries.len(), 1);
        s.entries[0]
            .supervisor
            .worker_pid()
            .expect("the worker runs")
    };
    let uid = me();
    assert_eq!(
        status_fields(pid, "Uid"),
        [uid; 4],
        "real, effective, saved, fs"
    );
    assert_eq!(status_fields(pid, "PPid"), [std::process::id()]);
    // DENY: log.emit is named by the operator but not requested, so not granted
    assert_eq!(
        grants.lock().unwrap().as_slice(),
        [vec!["derived.create".to_owned(), "source.read".to_owned()]]
    );
    r.stop_all(std::time::Duration::from_secs(2));
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&work);
}

/// s39cp8 DENY (SEAM-16 INV-EXT-39): a binding whose release is not in the bed's tree is `EXT_PROVIDER_MISSING`, takes
/// no slot and launches nothing (no slot directory is made). ALLOW twin: a staged release on the same resolver resolves.
#[test]
fn s39cp8_a_release_not_in_the_bed_tree_is_missing_and_launches_nothing() {
    let state = state_scratch("bedres-missing");
    let releases = state.join("releases");
    let work = scratch("bedres-missing-w");
    let cfg = DevResolverConfig {
        releases: state.clone(),
        scratch: work.clone(),
        capabilities: Vec::new(),
    };
    let r = bed_resolver(&cfg, None, None);
    assert!(matches!(
        r.bound(&bound(1, 1, [0x42; 32], None)),
        Err(ExtError::ProviderMissing)
    ));
    assert!(
        r.slots_in_use().is_empty(),
        "a missing release takes no slot"
    );
    assert_eq!(
        std::fs::read_dir(&work).unwrap().count(),
        0,
        "nothing launched"
    );
    let staged = Plugin::new(WORKER).install(&releases);
    assert!(r.bound(&bound(2, 1, staged, None)).is_ok());
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&work);
}

/// s39cp8 (the SEAM-19 owner's condition (1)): the bed tree runs the product validator unchanged, only the owner
/// differs. DENY: a group-writable entrypoint is refused by the bed tree exactly as by the product layout over the same
/// directory. ALLOW twin: the same tree with its `0555` entrypoint reads through both.
#[test]
fn s39cp8_a_bed_tree_refuses_a_group_writable_entrypoint_as_a_product_tree_does() {
    use std::os::unix::fs::PermissionsExt;
    let state = state_scratch("bedres-gw");
    let releases = state.join("releases");
    let release = Plugin::new(WORKER).install(&releases);
    let bed = ReleaseTree::bed(&state, me());
    let product = ReleaseTree::at_state(&state, me());
    assert!(bed.plugin(&release).is_ok() && product.plugin(&release).is_ok());
    let exe = releases
        .join(crate::releases::hex(&release))
        .join("bin/probe");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o575)).unwrap();
    let (b, p) = (bed.plugin(&release).err(), product.plugin(&release).err());
    assert!(b.is_some(), "a group-writable entrypoint was read");
    assert_eq!(b, p, "the bed tree refuses as the product tree does");
    let _ = std::fs::remove_dir_all(&state);
}
