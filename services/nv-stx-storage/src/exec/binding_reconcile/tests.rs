//! S3.6 R1/R2 over the in-memory metadata double (`audit_sealer::run_tests::Mem`, whose transactions ask the same
//! `ScopeGate` CP-019's do), in the default build: grants minted by the kernel from a storage live view with the
//! node's assignment, the two edges, their events, idempotence, the lost race and the refusals. Test-only, never
//! integration evidence (the real-TiKV half is the bed).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::HashMap;
use std::sync::Mutex;

use nv_stx_kernel::authority::LiveNamespace;
use nv_stx_metadata::authority::{Record, RecordKey, ScopePurpose};
use nv_stx_metadata::records::outbox::event_type;
use nv_stx_metadata::records::plugin_binding::{HookMode, StateReason, Subscription};
use nv_stx_metadata::records::policy_state::{BucketState, Versioning};
use nv_stx_types::context::{AdmissionRef, StorageFormatVersion};
use nv_stx_types::generation::{
    AdmissionGeneration, NamespaceEpoch, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::profile::{NamespaceProfileRef, TrustClass};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, ctx, scope, tid};
use crate::exec::bench_replay::RecoveryLive;

const PIN: [u8; 32] = [0xD1; 32];

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(0x02),
    }
}

fn bucket() -> BucketId {
    BucketId::from_bytes([0x33; 16]).unwrap()
}

fn local() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(0x1F),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

fn live_ns() -> LiveNamespace {
    LiveNamespace {
        profile: NamespaceProfileRef {
            profile_id: tid(0x09),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        storage_format: StorageFormatVersion(1),
        namespace_epoch: NamespaceEpoch::new(1).unwrap(),
    }
}

/// The live-view double: what this node serves, whether the namespace is Active and whether storage is admitted.
struct Views {
    served: Vec<NamespaceScope>,
    namespace: Mutex<Option<LiveNamespace>>,
    admitted: bool,
}

fn views() -> Views {
    Views {
        served: vec![ns()],
        namespace: Mutex::new(Some(live_ns())),
        admitted: true,
    }
}

impl ReconcileLive for Views {
    fn local(&self) -> LocalService {
        local()
    }
    fn served(&self) -> Vec<NamespaceScope> {
        self.served.clone()
    }
    fn live(&self, scope: NamespaceScope) -> LiveFuture<'_> {
        let view = ServedLive {
            inner: RecoveryLive {
                local: local(),
                admission: self.admitted.then_some(local().admission),
                scope,
                namespace: *self.namespace.lock().unwrap(),
                buckets: HashMap::new(),
            },
            served: self.served.clone(),
        };
        Box::pin(async move { Ok(Box::new(view) as Box<dyn LiveAuthority + Send>) })
    }
}

struct Ready(bool);
impl ReleaseReady for Ready {
    fn ready(&self, pin: &[u8; 32]) -> Readiness {
        if self.0 && *pin == PIN {
            Readiness::Ready
        } else {
            Readiness::NotReady
        }
    }
}

struct Usable(bool);
impl InstallationUsable for Usable {
    async fn usable<T: GuardedTxn + Send>(
        &self,
        _t: &mut T,
        _binding: &PluginBinding,
    ) -> Result<bool, MdError> {
        Ok(self.0)
    }
}

struct Idle(bool);
impl InFlight for Idle {
    fn idle(&self, _: BucketId, _: BindingId, _: u64) -> bool {
        self.0
    }
}

fn reconciler<U: InstallationUsable>(
    ready: Box<dyn ReleaseReady>,
    usable: U,
    idle: bool,
) -> Reconciler<U> {
    Reconciler::new(ready, usable, Box::new(Idle(idle)), 7)
}

/// Stores `v` at `k` in the namespace at revision 1, as its own writer left it.
fn put_row<R: Record>(mem: &Mem, k: &R::Key, v: &R) {
    put_row_at(mem, k, v, 1);
}

fn put_row_at<R: Record>(mem: &Mem, k: &R::Key, v: &R, revision: u64) {
    let mut body = Vec::new();
    v.encode_body(&mut body).unwrap();
    mem.rows
        .lock()
        .unwrap()
        .insert(k.encode(&scope(&ctx())).unwrap(), (revision, body));
}

fn get_row<R: Record>(mem: &Mem, k: &R::Key) -> Option<R> {
    mem.get::<R>(&scope(&ctx()), k)
}

fn bucket_row(mem: &Mem) {
    use nv_stx_types::canon::Cbe as _;
    use nv_stx_types::context::{BucketContext, BucketEncryptionSummary, EncryptionSummary};
    use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
    use nv_stx_types::profile::Selection;
    let context = BucketContext {
        bucket: bucket(),
        bucket_generation: BucketGeneration::new(1).unwrap(),
        pipeline_generation: PipelineGeneration::new(1).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
    }
    .to_cbe_vec();
    let b = BucketRecord {
        bucket_id: bucket().as_bytes().to_vec(),
        name: b"reconciled".to_vec(),
        owner_principal: vec![0x50; 16],
        created_at_ns: 1,
        versioning: Versioning::Enabled as i32,
        encryption_profile: tid::<nv_stx_types::id::BucketEncryptionProfileKind>(0x0E)
            .as_bytes()
            .to_vec(),
        pipeline_generation: 1,
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context,
        provider_attachment: Vec::new(),
        folders_ever: false,
    };
    put_row(mem, &BucketRecordKey { bucket: bucket() }, &b);
}

fn id(n: u8) -> BindingId {
    BindingId::from_bytes([n; 16]).unwrap()
}

/// Binding `n` of `bucket()` at `generation`, pinned to [`PIN`], in desired state `d` (mode `m`), effective `e`.
fn binding(
    n: u8,
    generation: u64,
    (d, m): (DesiredState, i32),
    e: EffectiveState,
) -> PluginBinding {
    PluginBinding {
        binding_id: vec![n; 16],
        generation,
        bucket_id: bucket().as_bytes().to_vec(),
        installation_id: vec![0x55; 16],
        installation_generation: 1,
        release_digest: PIN.to_vec(),
        schema_digest: vec![0xCD; 32],
        desired_state: d as i32,
        disable_mode: m,
        effective_state: e as i32,
        reason: if e == EffectiveState::Suspended {
            StateReason::RuntimeUnavailable as i32
        } else {
            0
        },
        subscriptions: vec![Subscription {
            hook: 1,
            mode: HookMode::Sync as i32,
            required: true,
            deadline_ms: 2_000,
        }],
        order: 1,
        settings: None,
    }
}

const ENABLED: (DesiredState, i32) = (DesiredState::Enabled, 0);
const DRAIN: (DesiredState, i32) = (DesiredState::Disabled, DisableMode::Drain as i32);
const CANCEL: (DesiredState, i32) = (DesiredState::Disabled, DisableMode::Cancel as i32);

/// The bucket record, its head row at `head` and `rows` at their own generations.
fn seed(mem: &Mem, head: u64, rows: &[PluginBinding]) {
    bucket_row(mem);
    put_row(
        mem,
        &PluginBindingKey::head(bucket()),
        &BindingSetHead {
            binding_set_generation: head,
        },
    );
    for b in rows {
        let k = PluginBindingKey::binding(bucket(), b.binding().unwrap(), b.generation).unwrap();
        put_row(mem, &k, b);
    }
}

fn row(mem: &Mem, n: u8, generation: u64) -> Option<PluginBinding> {
    get_row::<PluginBinding>(
        mem,
        &PluginBindingKey::binding(bucket(), id(n), generation).unwrap(),
    )
}

fn head(mem: &Mem) -> u64 {
    get_row::<BindingSetHead>(mem, &PluginBindingKey::head(bucket()))
        .unwrap()
        .binding_set_generation
}

/// The committed outbox events, in order: `(partition, type, commit_id, data)`.
fn events(mem: &Mem) -> Vec<(u32, String, Vec<u8>, Vec<u8>)> {
    mem.outbox
        .lock()
        .unwrap()
        .values()
        .map(|(_, e)| {
            (
                e.partition,
                e.r#type.clone(),
                e.commit_id.clone(),
                e.data.clone(),
            )
        })
        .collect()
}

fn sweep<U: InstallationUsable>(r: &Reconciler<U>, mem: &Mem, port: &Views) -> Swept {
    block_on(r.sweep(mem, port, "test"))
}

#[test]
fn s36_allow_a_pending_binding_activates_with_its_audit_event_in_the_same_transaction() {
    let mem = Mem::default();
    let pending = binding(1, 1, ENABLED, EffectiveState::Pending);
    seed(&mem, 1, std::slice::from_ref(&pending));
    let r = reconciler(Box::new(Ready(true)), Usable(true), true);
    let s = sweep(&r, &mem, &views());
    assert_eq!(
        (s.activated, s.disabled, s.lost, s.refused, s.failed),
        (1, 0, 0, 0, 0)
    );
    // the next generation is the row read, with only effective_state and generation moved
    let active = row(&mem, 1, 2).expect("generation 2 written");
    assert_eq!(
        active,
        PluginBinding {
            generation: 2,
            effective_state: EffectiveState::Active as i32,
            ..pending.clone()
        }
    );
    assert_eq!(
        row(&mem, 1, 1),
        Some(pending),
        "the read generation is never overwritten"
    );
    assert_eq!(head(&mem), 2, "the head moved by one");
    // binding.changed and ext.binding.activated, partition 0, one commit
    let ev = events(&mem);
    assert_eq!(ev.len(), 2);
    assert!(
        ev.iter()
            .all(|e| e.0 == 0 && e.2.len() == 16 && e.2 == ev[0].2)
    );
    assert_eq!(ev[0].1, event_type(EventClass::BindingChanged));
    let changed = BindingChanged::decode(&ev[0].3).unwrap();
    assert_eq!(
        (
            changed.binding,
            changed.binding_generation,
            changed.binding_set_generation
        ),
        (id(1), 2, 2)
    );
    assert_eq!(
        (changed.desired, changed.disable_mode),
        (DesiredState::Enabled, DisableMode::Unspecified)
    );
    assert_eq!(ev[1].1, event_type(EventClass::AuditRequired));
    let audit = nv_stx_telemetry::audit::decode(&ev[1].3).unwrap();
    let a = audit.event();
    assert_eq!(
        a.kind_code,
        nv_stx_telemetry::audit::kinds::EXT_BINDING_ACTIVATED
    );
    assert_eq!(a.action, 107);
    let target = a.target.as_ref().unwrap();
    assert_eq!(
        (target.resource_kind.as_str(), target.resource_id.as_slice()),
        ("plugin_binding", &[1u8; 16][..])
    );
    assert!(a.details.is_none(), "IDs only, never settings");
    // idempotent: a second sweep moves nothing more
    let again = sweep(&r, &mem, &views());
    assert_eq!((again.activated, again.disabled), (0, 0));
    assert_eq!((head(&mem), events(&mem).len()), (2, 2));
    assert!(row(&mem, 1, 3).is_none());
}

/// A unique empty releases directory under the temp dir.
fn releases_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nvstx-s36-{tag}-{}-{}",
        std::process::id(),
        now_ns()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn stage(root: &std::path::Path, pin: &[u8; 32]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let hex: String = pin.iter().map(|b| format!("{b:02x}")).collect();
    let d = root.join(hex);
    std::fs::create_dir(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    d
}

#[test]
fn s36_allow_the_start_sweep_activates_a_binding_whose_release_landed_while_storage_was_down() {
    let mem = Mem::default();
    seed(&mem, 1, &[binding(1, 1, ENABLED, EffectiveState::Pending)]);
    let root = releases_dir("restart");
    // before: the release is not staged, the binding stays Pending
    let before = reconciler(
        Box::new(StagedReleases { root: root.clone() }),
        Usable(true),
        true,
    );
    assert_eq!(sweep(&before, &mem, &views()).activated, 0);
    assert!(row(&mem, 1, 2).is_none());
    drop(before);
    // the release lands while storage is down; the new process's start sweep activates it
    stage(&root, &PIN);
    let after = reconciler(
        Box::new(StagedReleases { root: root.clone() }),
        Usable(true),
        true,
    );
    let s = block_on(after.sweep(&mem, &views(), "start"));
    assert_eq!(s.activated, 1);
    assert_eq!(
        row(&mem, 1, 2).unwrap().effective_state,
        EffectiveState::Active as i32
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn s36_staged_releases_reads_a_real_directory_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = releases_dir("staged");
    let r = StagedReleases { root: root.clone() };
    // DENY: absent, all-zero pin, a symlink to a staged directory, a group-writable directory
    assert_eq!(r.ready(&PIN), Readiness::NotReady);
    assert_eq!(r.ready(&[0; 32]), Readiness::NotReady);
    let real = stage(&root, &[0xA1; 32]);
    let link_hex: String = [0xA2u8; 32].iter().map(|b| format!("{b:02x}")).collect();
    std::os::unix::fs::symlink(&real, root.join(link_hex)).unwrap();
    assert_eq!(r.ready(&[0xA2; 32]), Readiness::NotReady);
    let open = stage(&root, &[0xA3; 32]);
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(r.ready(&[0xA3; 32]), Readiness::NotReady);
    // ALLOW: the staged directory
    assert_eq!(r.ready(&[0xA1; 32]), Readiness::Ready);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn s36_allow_a_draining_binding_with_nothing_in_flight_is_disabled() {
    let mem = Mem::default();
    let draining = binding(2, 4, DRAIN, EffectiveState::Draining);
    seed(&mem, 9, std::slice::from_ref(&draining));
    let r = reconciler(Box::new(Ready(true)), Usable(true), true);
    let s = sweep(&r, &mem, &views());
    assert_eq!((s.activated, s.disabled), (0, 1));
    assert_eq!(
        row(&mem, 2, 5).unwrap(),
        PluginBinding {
            generation: 5,
            effective_state: EffectiveState::Disabled as i32,
            ..draining
        }
    );
    assert_eq!(head(&mem), 10);
    // binding.changed only: no audit kind is registered for this edge
    let ev = events(&mem);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].1, event_type(EventClass::BindingChanged));
    let changed = BindingChanged::decode(&ev[0].3).unwrap();
    assert_eq!(
        (
            changed.desired,
            changed.disable_mode,
            changed.binding_generation
        ),
        (DesiredState::Disabled, DisableMode::Drain, 5)
    );
}

#[test]
fn s36_allow_the_disable_completes_with_the_release_missing_and_settings_the_plugin_cannot_decode()
{
    let mem = Mem::default();
    // canonical JSON MD stores, which the plugin's schema would refuse (a number field holding a string)
    let settings = br#"{"threshold":"not-a-number"}"#.to_vec();
    let draining = PluginBinding {
        settings: Some(settings.clone()),
        ..binding(3, 1, DRAIN, EffectiveState::Draining)
    };
    seed(&mem, 1, std::slice::from_ref(&draining));
    // no release staged anywhere, and no installation usable: neither is read for R2
    let root = releases_dir("missing");
    let r = reconciler(
        Box::new(StagedReleases { root: root.clone() }),
        NoInstallationRecord,
        true,
    );
    let s = sweep(&r, &mem, &views());
    assert_eq!(s.disabled, 1);
    let disabled = row(&mem, 3, 2).unwrap();
    assert_eq!(disabled.effective_state, EffectiveState::Disabled as i32);
    assert_eq!(
        disabled.settings,
        Some(settings),
        "the settings are carried, never parsed or dropped"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn s36_deny_a_release_not_staged_keeps_the_binding_pending() {
    let mem = Mem::default();
    seed(&mem, 1, &[binding(1, 1, ENABLED, EffectiveState::Pending)]);
    let r = reconciler(Box::new(Ready(false)), Usable(true), true);
    let s = sweep(&r, &mem, &views());
    assert_eq!((s.activated, s.failed), (0, 0));
    assert!(row(&mem, 1, 2).is_none());
    assert_eq!((head(&mem), events(&mem).len()), (1, 0));
}

#[test]
fn s36_deny_an_installation_removed_or_revoked_keeps_the_binding_pending() {
    let mem = Mem::default();
    seed(&mem, 1, &[binding(1, 1, ENABLED, EffectiveState::Pending)]);
    // the installation is not usable (removed, revoked)
    let r = reconciler(Box::new(Ready(true)), Usable(false), true);
    assert_eq!(sweep(&r, &mem, &views()).activated, 0);
    // the production stand-in reads no installation record yet, so it activates nothing (fail closed)
    let r = reconciler(Box::new(Ready(true)), NoInstallationRecord, true);
    assert_eq!(sweep(&r, &mem, &views()).activated, 0);
    assert!(row(&mem, 1, 2).is_none());
    assert_eq!((head(&mem), events(&mem).len()), (1, 0));
}

#[test]
fn s36_deny_no_other_state_moves_and_a_disabled_binding_is_never_activated() {
    let mem = Mem::default();
    let rows = [
        binding(
            1,
            1,
            (DesiredState::Disabled, DisableMode::Drain as i32),
            EffectiveState::Disabled,
        ),
        binding(2, 1, CANCEL, EffectiveState::Cancelling),
        binding(3, 1, ENABLED, EffectiveState::Suspended),
        binding(4, 1, ENABLED, EffectiveState::Active),
        binding(5, 1, CANCEL, EffectiveState::Disabled),
    ];
    seed(&mem, 1, &rows);
    let r = reconciler(Box::new(Ready(true)), Usable(true), true);
    let s = sweep(&r, &mem, &views());
    assert_eq!((s.activated, s.disabled), (0, 0));
    for n in 1..=5 {
        assert!(row(&mem, n, 2).is_none(), "binding {n} moved");
    }
    // a draining binding with a dispatch in flight stays Draining
    let mem = Mem::default();
    seed(&mem, 1, &[binding(6, 1, DRAIN, EffectiveState::Draining)]);
    let busy = reconciler(Box::new(Ready(true)), Usable(true), false);
    assert_eq!(sweep(&busy, &mem, &views()).disabled, 0);
    assert!(row(&mem, 6, 2).is_none());
    assert_eq!((head(&mem), events(&mem).len()), (1, 0));
}

/// A kernel-minted grant of `ns()` from [`views`].
fn grant() -> BindingReconcileGrant {
    let v = views();
    let live = block_on(v.live(ns())).unwrap();
    mint_binding_reconcile_grant(
        &*live,
        &local(),
        ns(),
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    )
    .unwrap()
}

/// The scope of one batch of `g` (revalidated against [`views`]) and its CommitId.
fn batch(g: &BindingReconcileGrant) -> (MetadataScope, CommitId) {
    let v = views();
    let live = block_on(v.live(ns())).unwrap();
    let pass = revalidate_binding_reconcile(&*live, &local(), g).unwrap();
    let commit = CommitId::from_bytes([0x5C; 16]).unwrap();
    (MetadataScope::for_binding_reconcile(pass, commit), commit)
}

#[test]
fn s36_deny_a_concurrent_generation_makes_the_edge_write_nothing() {
    let mem = Mem::default();
    seed(&mem, 1, &[binding(1, 1, ENABLED, EffectiveState::Pending)]);
    let r = reconciler(Box::new(Ready(true)), Usable(true), true);
    let g = grant();
    let (scope, commit) = batch(&g);
    assert_eq!(scope.purpose(), ScopePurpose::BindingReconcile);
    let edge = block_on(async {
        let mut t = mem
            .begin(&scope, TxnOptions::publication(scope.deadline()))
            .await
            .unwrap();
        let edge = r
            .stage_edge(&mut t, &g, local(), bucket(), commit)
            .await
            .unwrap();
        // another writer moves the bucket's binding set first (its head at the next revision)
        put_row_at(
            &mem,
            &PluginBindingKey::head(bucket()),
            &BindingSetHead {
                binding_set_generation: 2,
            },
            2,
        );
        (edge, t.commit(None).await)
    });
    assert_eq!(edge.0, Some(Edge::Activated(id(1), 2)));
    assert_eq!(edge.1.unwrap_err().code(), md::MD_CONFLICT);
    // the lost race wrote nothing
    assert!(row(&mem, 1, 2).is_none());
    assert!(events(&mem).is_empty());
}

#[test]
fn s36_deny_the_reconcile_scope_changes_no_desired_field_and_writes_no_other_family() {
    let mem = Mem::default();
    let pending = binding(1, 1, ENABLED, EffectiveState::Pending);
    seed(&mem, 1, std::slice::from_ref(&pending));
    let g = grant();
    let (scope, _) = batch(&g);
    let key = PluginBindingKey::binding(bucket(), id(1), 1).unwrap();
    let next = PluginBindingKey::binding(bucket(), id(1), 2).unwrap();
    block_on(async {
        let mut t = mem
            .begin(&scope, TxnOptions::publication(scope.deadline()))
            .await
            .unwrap();
        t.get_for_update::<PluginBinding>(&key)
            .await
            .unwrap()
            .unwrap();
        // DENY: the edge with the desired state moved too
        let moved = PluginBinding {
            generation: 2,
            effective_state: EffectiveState::Disabled as i32,
            desired_state: DesiredState::Disabled as i32,
            disable_mode: DisableMode::Drain as i32,
            ..pending.clone()
        };
        assert_eq!(
            t.put_if_revision(&next, &moved, None).unwrap_err().code(),
            md::MD_SCOPE_VIOLATION
        );
        // DENY: another family (the bucket record)
        let mut b = get_row::<BucketRecord>(&mem, &BucketRecordKey { bucket: bucket() }).unwrap();
        b.bucket_policy_generation = 2;
        assert_eq!(
            t.put_if_revision(&BucketRecordKey { bucket: bucket() }, &b, Some(1))
                .unwrap_err()
                .code(),
            md::MD_SCOPE_VIOLATION
        );
        // ALLOW: the Pending -> Active edge itself
        let active = PluginBinding {
            generation: 2,
            effective_state: EffectiveState::Active as i32,
            ..pending
        };
        t.put_if_revision(&next, &active, None).unwrap();
        let _ = t.rollback().await;
    });
}

#[test]
fn s36_deny_no_grant_for_an_unserved_inactive_or_unadmitted_namespace() {
    for (what, v) in [
        (
            "unserved",
            Views {
                served: vec![],
                ..views()
            },
        ),
        (
            "inactive",
            Views {
                namespace: Mutex::new(None),
                ..views()
            },
        ),
        (
            "unadmitted",
            Views {
                admitted: false,
                ..views()
            },
        ),
    ] {
        let mem = Mem::default();
        seed(&mem, 1, &[binding(1, 1, ENABLED, EffectiveState::Pending)]);
        let r = reconciler(Box::new(Ready(true)), Usable(true), true);
        // a sweep never visits an unserved namespace, so its step is driven directly: the kernel refuses the mint
        let s = if what == "unserved" {
            block_on(r.sweep_namespace_for_test(&mem, &v, ns()))
        } else {
            sweep(&r, &mem, &v)
        };
        assert_eq!((s.activated, s.refused), (0, 1), "{what}");
        assert!(row(&mem, 1, 2).is_none(), "{what}");
        assert!(events(&mem).is_empty(), "{what}");
    }
}

#[test]
fn s36_deny_a_namespace_moved_mid_sweep_stops_at_the_next_batch() {
    let mem = Mem::default();
    seed(&mem, 1, &[binding(1, 1, ENABLED, EffectiveState::Pending)]);
    let g = grant();
    // the namespace's epoch moves after the grant was minted: the next batch's revalidation refuses
    let v = views();
    *v.namespace.lock().unwrap() = Some(LiveNamespace {
        namespace_epoch: NamespaceEpoch::new(2).unwrap(),
        ..live_ns()
    });
    let r = reconciler(Box::new(Ready(true)), Usable(true), true);
    assert!(matches!(
        block_on(r.one_edge(&mem, &v, &g, bucket())),
        Err(Stop::Refused(_))
    ));
    assert!(row(&mem, 1, 2).is_none());
}

impl<U: InstallationUsable> Reconciler<U> {
    /// [`Reconciler::sweep`]'s per-namespace step for `scope`, whether or not the port serves it.
    async fn sweep_namespace_for_test<M: MetadataAuthority>(
        &self,
        md: &M,
        port: &dyn ReconcileLive,
        scope: NamespaceScope,
    ) -> Swept {
        let mut s = Swept::default();
        self.sweep_namespace(md, port, scope, &mut s).await;
        s
    }
}
