//! S2.7 3e: the binding resolver over the real release-tree reader and a test launcher. The launcher is the only
//! stand-in: it measures the executable with the production check (`PinnedExecutable::open`) and refuses a key of
//! another release as `SystemdLauncher::for_release` does, then hands out an in-process worker instead of a unit.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11

use super::*;
use crate::releases::ReleaseTree;
use crate::releases::tests::{Plugin, WORKER, me, scratch};
use nv_stx_extension_api::hooks::BoundedReason;
use std::path::PathBuf;

/// How a test worker answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// `Continue` when the request carries `dataset-id` metadata, else `Deny` (CP-007's put.admit rule).
    Policy,
    /// Every call fails with this error (a crash, a missed deadline).
    Fail(ExtError),
}

/// One launch: the slot, the key and the settings it was launched with.
pub(crate) type Launches = Arc<Mutex<Vec<(u32, WorkerKey, Vec<u8>)>>>;

/// (S3.8) The capabilities each launcher was made with, by slot, in order.
pub(crate) type Grants = Arc<Mutex<Vec<(u32, Vec<String>)>>>;

/// (S85) The unit grant each launcher would install (`grant_of`, as the product slots build it), by slot, in order.
pub(crate) type GrantResolvers = Arc<
    Mutex<
        Vec<(
            u32,
            Option<nv_stx_extension::sandbox::unit_launch::systemd::GrantResolver>,
        )>,
    >,
>;

/// The test slots: each launcher measures its executable and starts an in-process worker answering `answer`.
pub(crate) struct TestSlots {
    pub(crate) launches: Launches,
    pub(crate) answer: Answer,
    pub(crate) grants: Grants,
    pub(crate) resolvers: GrantResolvers,
}

impl SlotLaunch for TestSlots {
    fn launcher(
        &self,
        slot: u32,
        exe: PinnedExecutable,
        granted: Vec<String>,
        state: Option<StateGrant>,
    ) -> Result<Box<dyn WorkerLauncher>, ExtError> {
        self.resolvers
            .lock()
            .unwrap()
            .push((slot, grant_of(granted.clone(), state)));
        self.grants.lock().unwrap().push((slot, granted));
        Ok(Box::new(TestLauncher {
            slot,
            exe,
            launches: Arc::clone(&self.launches),
            answer: self.answer,
        }))
    }
}

struct TestLauncher {
    slot: u32,
    exe: PinnedExecutable,
    launches: Launches,
    answer: Answer,
}

impl WorkerLauncher for TestLauncher {
    fn launch(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
    ) -> Result<Box<dyn LiveWorker>, ExtError> {
        if self.exe.release != key.digest {
            return Err(ExtError::ProviderUnavailable);
        }
        // the production measurement: bytes that are not the release's entry start nothing
        self.exe.open().map_err(|_| ExtError::ProviderUnavailable)?;
        self.launches
            .lock()
            .unwrap()
            .push((self.slot, *key, config.settings_json.clone()));
        Ok(Box::new(TestWorker {
            release: self.exe.release,
            answer: self.answer,
        }))
    }
}

struct TestWorker {
    release: [u8; 32],
    answer: Answer,
}

fn has_dataset(md: &[(&[u8], &[u8])]) -> bool {
    md.iter().any(|(k, _)| *k == b"dataset-id")
}

impl LiveWorker for TestWorker {
    fn digest(&self) -> [u8; 32] {
        self.release
    }
    fn pid(&self) -> i32 {
        7
    }
    fn gate(
        &mut self,
        _hook: HookId,
        input: MetadataView<'_>,
        _deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        match self.answer {
            Answer::Fail(e) => Err(e),
            Answer::Policy if has_dataset(input.user_metadata) => Ok(GateOutcome::Continue),
            Answer::Policy => Ok(GateOutcome::Deny {
                reason: BoundedReason::new("dataset-id metadata is required"),
                code: None,
            }),
        }
    }
    fn pre_publish(
        &mut self,
        _hook: HookId,
        input: CandidateView<'_>,
        _deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        match self.answer {
            Answer::Fail(e) => Err(e),
            Answer::Policy if has_dataset(input.user_metadata) => Ok(PrePublishOutcome::Publish {
                metadata: Vec::new(),
            }),
            Answer::Policy => Ok(PrePublishOutcome::Deny {
                reason: BoundedReason::new("dataset-id metadata is required"),
            }),
        }
    }
    // S3.8: a window naming `dataset-id` continues, any other is vetoed (CP-007's inspect-body rule, in brief)
    fn inspect(
        &mut self,
        _hook: HookId,
        input: nv_stx_extension_api::dispatch::WindowView<'_>,
        _deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        match self.answer {
            Answer::Fail(e) => Err(e),
            Answer::Policy if input.bytes.windows(10).any(|w| w == b"dataset-id") => {
                Ok(GateOutcome::Continue)
            }
            Answer::Policy => Ok(GateOutcome::Deny {
                reason: BoundedReason::new("a record has no dataset-id"),
                code: None,
            }),
        }
    }
    fn kill(&mut self) {}
}

/// A resolver over the trees under `root`, with `n` slots from 1_000_000, launching through [`TestSlots`].
pub(crate) fn resolver(root: &std::path::Path, n: u32, answer: Answer) -> (Resolver, Launches) {
    let (r, launches, _) = granting(root, n, answer);
    (r, launches)
}

/// [`resolver`], with the grants its slots' launchers were made with.
fn granting(root: &std::path::Path, n: u32, answer: Answer) -> (Resolver, Launches, Grants) {
    let launches = Launches::default();
    let grants = Grants::default();
    let r = Resolver::new(
        Arc::new(ReleaseTree::at(root, me())),
        Arc::new(TestSlots {
            launches: Arc::clone(&launches),
            answer,
            grants: Arc::clone(&grants),
            resolvers: GrantResolvers::default(),
        }),
        1_000_000..1_000_000 + n,
    );
    (r, launches, grants)
}

/// The namespace the test bindings are read under (the verified scope's, `binding_gate::resolved_plans`).
pub(crate) const NS: [u8; 16] = [0x4E; 16];

/// The binding `n` of `release` at `generation`, with `settings`, read under [`NS`].
pub(crate) fn bound(n: u8, generation: u64, release: [u8; 32], settings: Option<&[u8]>) -> Bound {
    Bound {
        binding: [n; 16],
        generation,
        release,
        settings: settings.map(<[u8]>::to_vec),
        set_generation: 1,
        namespace: Some(NS),
        tenant: None,
        bucket: None,
    }
}

fn ask(w: &BoundWorker, md: &[(&[u8], &[u8])]) -> Result<GateOutcome, ExtError> {
    w.supervisor.gate_configured(
        &w.key,
        &w.config,
        None,
        HookId::from_name("put.admit").unwrap(),
        MetadataView {
            content_type: b"text/csv",
            user_metadata: md,
        },
        Duration::from_secs(2),
    )
}

const DS: &[(&[u8], &[u8])] = &[(b"dataset-id", b"ds-1")];

/// ALLOW and DENY through the bound worker: a binding resolves to its release's worker on a storage slot, launched
/// once with the binding's key and settings; the worker's own policy allows one request and vetoes the other.
#[test]
fn s27_3e_a_binding_runs_on_its_own_worker_with_its_settings() {
    let root = scratch("resolve");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let b = bound(1, 1, release, Some(br#"{"mode":"enforce"}"#));
    let w = r.bound(&b).unwrap();
    assert_eq!(w.release(), release);
    assert_eq!(ask(&w, DS), Ok(GateOutcome::Continue));
    assert!(matches!(ask(&w, &[]), Ok(GateOutcome::Deny { .. })));
    // the same key is the same worker: one launch, on the first slot, with the binding's settings
    let w2 = r.bound(&b).unwrap();
    assert_eq!(ask(&w2, DS), Ok(GateOutcome::Continue));
    assert_eq!(
        *launches.lock().unwrap(),
        vec![(
            1_000_000,
            WorkerKey {
                binding: [1; 16],
                generation: 1,
                digest: release,
                namespace: Some(NS),
            },
            br#"{"mode":"enforce"}"#.to_vec()
        )]
    );
    // the worker serves its own binding only (INV-EXT-29)
    let other = BindingRef {
        binding: [9; 16],
        generation: 1,
        settings_json: None,
    };
    let ctx = crate::exec::audit_sealer::run_tests::ctx();
    assert_eq!(
        w.metadata_gate_bound(
            &ctx,
            HookId::from_name("put.admit").unwrap(),
            MetadataView {
                content_type: b"",
                user_metadata: DS,
            },
            Duration::from_secs(1),
            other
        ),
        Err(ExtError::ProviderUnavailable)
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// SEAM-16 INV-EXT-15 (S4.23 piece B): a bound worker's key carries the namespace of the scope its binding was read
/// under, which scopes its egress grant.
/// - DENY: a binding with no namespace is refused before any lookup or launch, never defaulted; while namespace A's
///   worker serves, the same binding under namespace B is refused, never handed A's worker.
/// - ALLOW: once A's worker is idle, B gets its own worker, launched with B's key; A's worker is never B's.
#[test]
fn s27_3e_a_worker_never_resolves_under_another_namespace() {
    let root = scratch("resolve-ns");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let none = Bound {
        namespace: None,
        ..bound(1, 1, release, None)
    };
    assert!(matches!(r.bound(&none), Err(ExtError::ProviderUnavailable)));
    assert!(
        launches.lock().unwrap().is_empty(),
        "no namespace: nothing launched"
    );
    // namespace A
    let wa = r.bound(&bound(1, 1, release, None)).unwrap();
    assert_eq!(wa.key.namespace, Some(NS));
    // the worker launches on its first call, with A's key
    assert_eq!(ask(&wa, DS), Ok(GateOutcome::Continue));
    // namespace B while A's worker serves: refused, A's worker is not handed out
    const NS_B: [u8; 16] = [0x42; 16];
    let in_b = Bound {
        namespace: Some(NS_B),
        ..bound(1, 1, release, None)
    };
    assert!(matches!(r.bound(&in_b), Err(ExtError::ProviderUnavailable)));
    assert_eq!(launches.lock().unwrap().len(), 1);
    // A idle: B gets its own worker under B's key
    drop(wa);
    let wb = r.bound(&in_b).unwrap();
    assert_eq!(wb.key.namespace, Some(NS_B));
    assert_eq!(ask(&wb, DS), Ok(GateOutcome::Continue));
    let l = launches.lock().unwrap();
    assert_eq!(l.len(), 2);
    assert_eq!(l[0].1.namespace, Some(NS));
    assert_eq!(l[1].1.namespace, Some(NS_B));
    drop(l);
    let _ = std::fs::remove_dir_all(&root);
}

/// DENY: a release with no tree on this node is `ProviderMissing` and takes no slot; a tree whose executable bytes
/// are not its manifest's entry starts nothing (`ProviderUnavailable`); neither is ever a pass. ALLOW twin: the intact
/// release on the same resolver starts.
#[test]
fn s27_3e_a_missing_or_mismatched_release_refuses_and_launches_nothing() {
    let root = scratch("refuse");
    let (r, launches) = resolver(&root, 1, Answer::Policy);
    assert!(matches!(
        r.bound(&bound(1, 1, [0x42; 32], None)),
        Err(ExtError::ProviderMissing)
    ));
    assert!(
        r.slots_in_use().is_empty(),
        "a missing release takes no slot"
    );
    // the executable's bytes changed after install: the manifest still names the original digest
    let release = Plugin::new(WORKER).install(&root);
    let exe: PathBuf = root.join(crate::releases::hex(&release)).join("bin/probe");
    std::fs::set_permissions(
        &exe,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
    )
    .unwrap();
    std::fs::write(&exe, b"\x7fELF other bytes").unwrap();
    std::fs::set_permissions(
        &exe,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o555),
    )
    .unwrap();
    let w = r.bound(&bound(1, 1, release, None)).unwrap();
    assert_eq!(ask(&w, DS), Err(ExtError::ProviderUnavailable));
    assert!(launches.lock().unwrap().is_empty(), "no worker started");
    drop(w);
    // ALLOW twin: another, intact release resolves and starts
    let good = Plugin::new(b"\x7fELF intact worker").install(&root);
    let w = r.bound(&bound(2, 1, good, None)).unwrap();
    assert_eq!(ask(&w, DS), Ok(GateOutcome::Continue));
    assert_eq!(launches.lock().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&root);
}

/// Tenancy (DENY and ALLOW): two bindings of two tenants' installations, each pinned to its own release, resolve to two
/// workers on two slots; binding A's requests run only A's release and never B's, and B's only B's.
#[test]
fn s27_3e_a_binding_never_runs_another_bindings_release() {
    let root = scratch("tenancy");
    let ra = Plugin::new(b"\x7fELF tenant A worker").install(&root);
    let rb = Plugin::new(b"\x7fELF tenant B worker").install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let wa = r.bound(&bound(0xA, 1, ra, None)).unwrap();
    let wb = r.bound(&bound(0xB, 1, rb, None)).unwrap();
    assert_eq!((wa.release(), wb.release()), (ra, rb));
    assert_eq!(ask(&wa, DS), Ok(GateOutcome::Continue));
    assert_eq!(ask(&wb, DS), Ok(GateOutcome::Continue));
    let l = launches.lock().unwrap().clone();
    assert_eq!(l.len(), 2);
    let of = |n: u8| l.iter().find(|(_, k, _)| k.binding == [n; 16]).unwrap();
    assert_eq!(of(0xA).1.digest, ra);
    assert_eq!(of(0xB).1.digest, rb);
    assert_ne!(of(0xA).0, of(0xB).0, "two slots, two workers");
    // DENY: a key that pins B's release is never launched by A's slot's launcher (the launcher refuses another release)
    let a_slot_launcher = TestSlots {
        launches: Launches::default(),
        answer: Answer::Policy,
        grants: Grants::default(),
        resolvers: GrantResolvers::default(),
    }
    .launcher(
        of(0xA).0,
        ReleaseTree::at(&root, me()).plugin(&ra).unwrap().exe,
        Vec::new(),
        None,
    )
    .unwrap();
    assert!(
        a_slot_launcher
            .launch(
                &WorkerKey {
                    binding: [0xA; 16],
                    generation: 1,
                    digest: rb,
                    namespace: Some(NS),
                },
                &BindingConfigOffer::default()
            )
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Bounded slots: with every slot serving, a new binding is refused (never served by another binding's worker); an
/// idle entry is evicted for it; a new generation of a binding replaces its worker on the same slot.
#[test]
fn s27_3e_slots_are_bounded_evicted_when_idle_and_reused_by_a_new_generation() {
    let root = scratch("slots");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 1, Answer::Policy);
    let held = r.bound(&bound(1, 1, release, None)).unwrap();
    assert!(matches!(
        r.bound(&bound(2, 1, release, None)),
        Err(ExtError::ProviderUnavailable)
    ));
    drop(held);
    let w2 = r.bound(&bound(2, 1, release, None)).unwrap();
    assert_eq!(r.slots_in_use(), vec![([2; 16], 1_000_000)]);
    // a new generation of a binding still serving is refused (transient), and replaces it once idle
    assert!(matches!(
        r.bound(&bound(2, 2, release, None)),
        Err(ExtError::ProviderUnavailable)
    ));
    drop(w2);
    let w3 = r.bound(&bound(2, 2, release, None)).unwrap();
    assert_eq!(w3.key.generation, 2);
    assert_eq!(r.slots_in_use(), vec![([2; 16], 1_000_000)]);
    let _ = std::fs::remove_dir_all(&root);
}

/// S3.8 (SEAM-16 INV-EXT-14). ALLOW: a release requesting `state.private` and `metric.emit`, under an operator grant
/// of `state.private` and `log.emit`, is launched with `state.private` only. DENY: with no operator grant, or a release
/// that requests nothing, the launcher is granted nothing (every host call denied), whatever the other side names.
#[test]
fn s3_8_a_bound_worker_is_granted_its_requests_the_operator_grants_only() {
    let root = scratch("grant");
    let mut p = Plugin::new(WORKER);
    p.manifest["extension"]["capabilities"] = serde_json::json!([
        {"name": "state.private", "version": "1", "reason": "r"},
        {"name": "metric.emit", "version": "1", "reason": "r"},
    ]);
    let requesting = p.install(&root);
    let plain = Plugin::new(WORKER).install(&root);
    let operator = || vec!["state.private".to_owned(), "log.emit".to_owned()];
    // ALLOW
    let (r, _, grants) = granting(&root, 2, Answer::Policy);
    let r = r.with_operator_grant(operator());
    r.bound(&bound(1, 1, requesting, None)).unwrap();
    assert_eq!(
        grants.lock().unwrap().as_slice(),
        [(1_000_000, vec!["state.private".to_owned()])]
    );
    // DENY: no operator grant
    let (r, _, grants) = granting(&root, 2, Answer::Policy);
    r.bound(&bound(1, 1, requesting, None)).unwrap();
    assert_eq!(grants.lock().unwrap().as_slice(), [(1_000_000, Vec::new())]);
    // DENY: the release requests nothing
    let (r, _, grants) = granting(&root, 2, Answer::Policy);
    let r = r.with_operator_grant(operator());
    r.bound(&bound(2, 1, plain, None)).unwrap();
    assert_eq!(grants.lock().unwrap().as_slice(), [(1_000_000, Vec::new())]);
    let _ = std::fs::remove_dir_all(&root);
}

/// S3.8 (review M1): the grant the product slots install. ALLOW: `state.private` granted is in every launch's host
/// grant, with no egress. DENY: a name the worker unit does not implement is dropped (`HostGrant::of`), and nothing
/// granted installs no grant at all.
#[test]
fn s3_8_the_product_slots_install_the_granted_capabilities() {
    let key = WorkerKey {
        binding: [1; 16],
        generation: 1,
        digest: [2; 32],
        namespace: Some(NS),
    };
    let g = grant_of(
        vec!["state.private".to_owned(), "native.map-window".to_owned()],
        None,
    )
    .expect("a grant is installed");
    let h = g(&key).expect("every launch gets it");
    assert!(h.capabilities.contains("state.private"));
    assert!(!h.capabilities.contains("native.map-window"));
    assert_eq!(h.capabilities.len(), 1);
    assert!(h.egress.is_none());
    // (S85) no state source: no store, so a binding-private state call stays EXT_UNSUPPORTED
    assert!(h.state.is_none());
    assert!(grant_of(Vec::new(), None).is_none());
}

/// The product resolver's slots are storage's own, at most [`MAX_WORKERS`], from the first slot uid.
#[test]
fn s27_3e_the_product_resolver_uses_storage_slots_only() {
    let root = scratch("product");
    let r = Resolver::product(Arc::new(ReleaseTree::at(&root, me())), Vec::new());
    let s = r.state.lock().unwrap();
    let mut free = s.free.clone();
    free.sort_unstable();
    let want: Vec<u32> = (0..u32::try_from(MAX_WORKERS).unwrap())
        .map(|i| nv_stx_config::worker_slots::SLOT_UID_FIRST + i)
        .collect();
    assert_eq!(free, want);
    assert!(free.iter().all(|u| crate::workers::POOL.unit(*u).is_some()));
    drop(s);
    let _ = std::fs::remove_dir_all(&root);
}
