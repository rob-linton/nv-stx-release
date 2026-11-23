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
    /// (S4.23 t5 slice 2) An `object.committed` job worker that, as the broker does, opens its output under the grant
    /// its lease names (if any) and stages one output for source `k1`, then acknowledges whatever the lease answered.
    Output,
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
        granted: &[String],
        state: Option<StateGrant>,
    ) -> Result<Box<dyn WorkerLauncher>, ExtError> {
        self.resolvers
            .lock()
            .unwrap()
            .push((slot, grant_of(granted, None, state)));
        self.grants.lock().unwrap().push((slot, granted.to_vec()));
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
            killed: false,
        }))
    }
}

struct TestWorker {
    release: [u8; 32],
    answer: Answer,
    /// (S3.9 P3) Killed: every later call answers `EXT_WORKER_CRASHED`, as a dead process's session does.
    killed: bool,
}

fn has_dataset(md: &[(&[u8], &[u8])]) -> bool {
    md.iter().any(|(k, _)| *k == b"dataset-id")
}

impl LiveWorker for TestWorker {
    fn digest(&self) -> [u8; 32] {
        self.release
    }
    // (S3.9 P3) no real process: 0, which `ext.worker.kill` never signals (it kills through `kill` instead)
    fn pid(&self) -> i32 {
        0
    }
    fn gate(
        &mut self,
        _hook: HookId,
        input: MetadataView<'_>,
        _deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        match self.answer {
            Answer::Fail(e) => Err(e),
            Answer::Output => Ok(GateOutcome::Continue),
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
            Answer::Output => Ok(PrePublishOutcome::Publish {
                metadata: Vec::new(),
            }),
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
            Answer::Output => Ok(GateOutcome::Continue),
            Answer::Policy if input.bytes.windows(10).any(|w| w == b"dataset-id") => {
                Ok(GateOutcome::Continue)
            }
            Answer::Policy => Ok(GateOutcome::Deny {
                reason: BoundedReason::new("a record has no dataset-id"),
                code: None,
            }),
        }
    }
    // (S4.23 slice 1c) an `object.committed` event: acknowledged under the same rule as the gates, a denial for good
    fn observe(
        &mut self,
        _hook: HookId,
        object: nv_stx_extension::supervisor::ObservedObject<'_>,
        _deadline: Duration,
        _lease: Option<&dyn nv_stx_extension::broker::job::JobLease>,
    ) -> Result<(), ExtError> {
        if self.killed {
            return Err(ExtError::WorkerCrashed);
        }
        match self.answer {
            Answer::Fail(e) => Err(e),
            Answer::Output => {
                if let Some(l) = _lease
                    && let Some(grant) = l.output_grant()
                {
                    let _ = l.open_output(grant, b".nvstx-derived/k1.txt", b"text/plain");
                    let _ = l.stage_output(nv_stx_extension_api::publication::DerivedOutput {
                        key: b".nvstx-derived/k1.txt".to_vec(),
                        content_type: b"text/plain".to_vec(),
                        body: b"hi".to_vec(),
                    });
                }
                Ok(())
            }
            Answer::Policy if has_dataset(object.user_metadata) => Ok(()),
            Answer::Policy => Err(ExtError::HookDenied),
        }
    }
    // (S2.8) a `config.validate` callback: VALID when the candidate names `mode` (CP-007's rule), else one finding
    fn config_validate(
        &mut self,
        query: &nv_stx_extension::rpc::callback::ValidateQuery,
        _deadline: Duration,
    ) -> Result<nv_stx_extension::rpc::callback::ValidateVerdict, ExtError> {
        use nv_stx_extension::rpc::callback::{Finding, ValidateVerdict};
        match self.answer {
            Answer::Fail(e) => Err(e),
            Answer::Output => Ok(ValidateVerdict::Valid),
            Answer::Policy if query.fields().any(|f| f == "mode") => Ok(ValidateVerdict::Valid),
            Answer::Policy => Ok(ValidateVerdict::Invalid(vec![Finding {
                field_id: "mode".into(),
                code: "REQUIRED".into(),
                message: "a mode is required".into(),
            }])),
        }
    }
    fn kill(&mut self) {
        self.killed = true;
    }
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
        output: None,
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
        &[],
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
        &["state.private".to_owned(), "native.map-window".to_owned()],
        None,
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
    assert!(grant_of(&[], None, None).is_none());
}

/// The product resolver's slots are storage's own, at most [`MAX_WORKERS`], from the first slot uid.
#[test]
fn s27_3e_the_product_resolver_uses_storage_slots_only() {
    let root = scratch("product");
    let r = Resolver::product(
        Arc::new(ReleaseTree::at(&root, me())),
        SystemdSlots::default(),
        Vec::new(),
    );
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

/// (S4.23 task 5) The operator's reach for the grant tests: one destination, `hook-a`, of namespace `A`, and no TLS
/// configuration, so nothing is ever sent (no dial can leave a test).
fn reach_of_a() -> super::WebhookReach {
    use nv_stx_extension::broker::egress::{EgressNet, WebhookDestination, WebhookDestinations};
    let set = WebhookDestinations::new(
        nv_stx_types::generation::ConfigGeneration::new(1).unwrap(),
        vec![
            WebhookDestination::new(
                "hook-a",
                nv_stx_types::id::NamespaceId::from_bytes(NS_A).unwrap(),
                "https://hooks.example.com/a",
                vec![7; 32],
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let net = EgressNet {
        policy: Arc::new(nv_stx_net::egress::ProductionPolicy),
        resolver: Arc::new(nv_stx_net::egress::SystemResolver),
        tls: None,
        now_s: Arc::new(|| 1_800_000_000),
        io_timeout: std::time::Duration::from_secs(1),
    };
    (Arc::new(set), net)
}

const NS_A: [u8; 16] = [0xA1; 16];
const NS_B: [u8; 16] = [0xB2; 16];

fn key_in(namespace: Option<[u8; 16]>) -> WorkerKey {
    WorkerKey {
        binding: [0xBD; 16],
        generation: 1,
        digest: [9; 32],
        namespace,
    }
}

/// S4.23 task 5, the product host grant (SEAM-16 INV-EXT-14, -15, -60).
/// - DENY: a release that does not declare `egress:https-webhook-v1` gets no egress and no such capability, whatever
///   the operator configured; a worker of namespace B naming A's destination is refused `EXT_CAPABILITY_DENIED`
///   before anything is dialled; a key with no namespace gets no egress; a node with no `[webhook_egress]` gives none;
///   a declared capability outside the unit's set is never granted.
/// - ALLOW: a release declaring it, keyed to namespace A, gets the capability and an egress that takes A's own
///   destination past the namespace check (here it then ends `EXT_DEPENDENCY_UNAVAILABLE`: the test net has no TLS, so
///   nothing is sent).
#[test]
fn s423_the_product_grant_is_the_releases_declared_capabilities_and_its_own_namespaces_egress() {
    use nv_stx_extension::broker::egress::PROFILE_HTTPS_WEBHOOK_V1;
    let declared = vec![
        "log.emit".to_owned(),
        super::EGRESS_CAPABILITY.to_owned(),
        "native.op:dma".to_owned(),
    ];
    let deadline = || std::time::Instant::now() + std::time::Duration::from_secs(1);
    // ALLOW
    let g = super::grant_resolver(&declared, Some(reach_of_a()))(&key_in(Some(NS_A))).unwrap();
    assert!(g.capabilities.contains(super::EGRESS_CAPABILITY));
    assert!(g.capabilities.contains("log.emit"));
    assert!(
        !g.capabilities.contains("native.op:dma"),
        "outside the unit's set"
    );
    let e = g.egress.expect("A's worker has an egress");
    assert_eq!(
        e.request(PROFILE_HTTPS_WEBHOOK_V1, "hook-a", "d1", b"{}", deadline()),
        Err(ExtError::DependencyUnavailable),
        "A's own destination passes the namespace check (no TLS here: nothing sent)"
    );
    // DENY: B's worker naming A's destination
    let g = super::grant_resolver(&declared, Some(reach_of_a()))(&key_in(Some(NS_B))).unwrap();
    let e = g.egress.expect("B's worker has its own (empty) egress");
    assert_eq!(
        e.request(PROFILE_HTTPS_WEBHOOK_V1, "hook-a", "d1", b"{}", deadline()),
        Err(ExtError::CapabilityDenied)
    );
    // DENY: not declared, no namespace, no reach
    let undeclared = vec!["log.emit".to_owned()];
    let g = super::grant_resolver(&undeclared, Some(reach_of_a()))(&key_in(Some(NS_A))).unwrap();
    assert!(g.egress.is_none());
    assert!(!g.capabilities.contains(super::EGRESS_CAPABILITY));
    let g = super::grant_resolver(&declared, Some(reach_of_a()))(&key_in(None)).unwrap();
    assert!(g.egress.is_none());
    let g = super::grant_resolver(&declared, None)(&key_in(Some(NS_A))).unwrap();
    assert!(g.egress.is_none());
}

/// S2.8: the resolver runs a release's `config.validate` callback (`SettingsCallback`).
/// - ALLOW: on a preview worker of that release (keyed to no binding, generation 0, in the create's namespace,
///   launched with no settings), whose verdict is returned as stated; a second query reuses it.
/// - DENY: a release not on this node launches nothing and is an error, never a verdict; the preview key names no
///   `BindingId`, so its host grant holds no egress even for a release declaring it and a namespace with
///   destinations (SEAM-17 §3.16.7: callbacks have no network).
#[test]
fn s28_a_validate_callback_runs_on_a_preview_worker_of_the_release() {
    use crate::scc_metadata::descriptor::SettingsCallback;
    use nv_stx_extension::rpc::callback::{ValidateQuery, ValidateVerdict};
    let root = scratch("validate");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let with_mode = ValidateQuery::new("mode", "\"observe\"").unwrap();
    assert_eq!(
        r.validate(release, NS_A, &with_mode),
        Ok(ValidateVerdict::Valid)
    );
    let without = ValidateQuery::new("max_id_len", "8").unwrap();
    assert!(matches!(
        r.validate(release, NS_A, &without),
        Ok(ValidateVerdict::Invalid(f)) if f.len() == 1
    ));
    {
        let l = launches.lock().unwrap();
        assert_eq!(l.len(), 1, "one preview worker, reused");
        let (_, key, settings) = &l[0];
        assert_eq!(
            *key,
            WorkerKey {
                binding: [0; 16],
                generation: 0,
                digest: release,
                namespace: Some(NS_A),
            }
        );
        assert_eq!(*settings, BindingConfigOffer::default().settings_json);
        // no egress on the preview key, whatever the release declares and the namespace has
        let g =
            super::grant_resolver(&[super::EGRESS_CAPABILITY.to_owned()], Some(reach_of_a()))(key)
                .unwrap();
        assert!(g.egress.is_none());
    }
    // DENY: a release not on this node
    let mut missing = release;
    missing[0] ^= 0xFF;
    assert!(r.validate(missing, NS_A, &with_mode).is_err());
    assert_eq!(launches.lock().unwrap().len(), 1, "nothing launched for it");
}

/// A resolver over the node layout under the scratch state directory `state` (trees in `releases/`, markers in
/// `releases-withdrawn/`), with `n` slots, launching through [`TestSlots`].
fn resolver_at_state(state: &std::path::Path, n: u32, answer: Answer) -> (Resolver, Launches) {
    let launches = Launches::default();
    let r = Resolver::new(
        Arc::new(ReleaseTree::at_state(state, me())),
        Arc::new(TestSlots {
            launches: Arc::clone(&launches),
            answer,
            grants: Grants::default(),
            resolvers: GrantResolvers::default(),
        }),
        1_000_000..1_000_000 + n,
    );
    (r, launches)
}

/// Red-then-green: after the last removal's marker, a new binding and a dispatch of the digest are refused.
#[test]
fn s16_withdraw_red_then_green_a_new_binding_and_a_dispatch_are_refused() {
    use crate::releases::tests::{state_scratch, withdraw};
    let state = state_scratch("withdraw-green");
    let release = Plugin::new(WORKER).install(&state.join(crate::releases::RELEASES));
    let (r, _launches) = resolver_at_state(&state, 2, Answer::Policy);
    let w = r.bound(&bound(1, 1, release, None)).unwrap();
    assert_eq!(ask(&w, DS), Ok(GateOutcome::Continue));
    drop(w);
    // the helper's marker, where WithdrawRelease writes it: beside releases/, never inside a tree
    withdraw(&state, &release);
    let new_binding = ReleaseTree::at_state(&state, me())
        .plugin(&release)
        .map(|_| ());
    let dispatch = r.bound(&bound(1, 1, release, None)).map(|_| ());
    let _ = std::fs::remove_dir_all(&state);
    // on main bade0bb37d this was (Ok(()), Ok(())): the removed release kept serving and could be bound again
    assert_eq!(
        (new_binding, dispatch),
        (
            Err(nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE),
            Err(ExtError::ProviderUnavailable)
        )
    );
}

/// DENY: a dispatch on a withdrawn digest is refused with one warn; ALLOW: another release's binding still serves.
#[test]
fn s16_withdraw_a_dispatch_on_a_withdrawn_digest_is_refused_with_one_warn() {
    use crate::releases::tests::{WITHDRAWN_LINE, logged, state_scratch, withdraw};
    let state = state_scratch("withdraw-dispatch");
    let releases = state.join(crate::releases::RELEASES);
    let gone = Plugin::new(WORKER).install(&releases);
    let kept = Plugin::new(b"\x7fELF a release never removed").install(&releases);
    let (r, launches) = resolver_at_state(&state, 2, Answer::Policy);
    withdraw(&state, &gone);
    let (refused, text) = logged(|| r.bound(&bound(1, 1, gone, None)).map(|_| ()));
    assert_eq!(refused, Err(ExtError::ProviderUnavailable));
    assert_eq!(text.matches(WITHDRAWN_LINE).count(), 1, "{text}");
    assert!(
        launches.lock().unwrap().is_empty(),
        "nothing launched for it"
    );
    // ALLOW: a live, never-removed release beside it serves
    let w = r.bound(&bound(2, 1, kept, None)).unwrap();
    assert_eq!(ask(&w, DS), Ok(GateOutcome::Continue));
    let _ = std::fs::remove_dir_all(&state);
}

/// DENY: with a warm worker present, the marker refuses the next dispatch and the worker is retired, never reused;
/// ALLOW: the reinstall removes the marker and a fresh worker serves.
#[test]
fn s16_withdraw_a_warm_worker_is_retired_and_never_reused() {
    use crate::releases::tests::{state_scratch, withdraw};
    let state = state_scratch("withdraw-warm");
    let release = Plugin::new(WORKER).install(&state.join(crate::releases::RELEASES));
    let (r, launches) = resolver_at_state(&state, 2, Answer::Policy);
    let b = bound(1, 1, release, None);
    let warm = r.bound(&b).unwrap();
    assert_eq!(ask(&warm, DS), Ok(GateOutcome::Continue));
    assert!(warm.supervisor.worker_pid().is_some(), "the worker is warm");
    withdraw(&state, &release);
    // the next dispatch: refused, never handed the warm worker
    assert!(matches!(r.bound(&b), Err(ExtError::ProviderUnavailable)));
    // the warm worker was idle: retired now, ended, and the supervisor refuses every later call on it
    assert!(
        warm.supervisor.worker_pid().is_none(),
        "the warm worker was not ended"
    );
    assert_eq!(ask(&warm, DS), Err(ExtError::ProviderUnavailable));
    assert_eq!(launches.lock().unwrap().len(), 1, "nothing relaunched");
    // its entry leaves, freeing the slot, once no call holds it
    drop(warm);
    assert!(matches!(r.bound(&b), Err(ExtError::ProviderUnavailable)));
    assert!(r.slots_in_use().is_empty(), "{:?}", r.slots_in_use());
    // ALLOW: the reinstall's InstallRelease removes the marker; a fresh worker (a new launch) serves again
    std::fs::remove_file(
        state
            .join(crate::releases::WITHDRAWN_DIR)
            .join(crate::releases::hex(&release)),
    )
    .unwrap();
    let fresh = r.bound(&b).unwrap();
    assert_eq!(ask(&fresh, DS), Ok(GateOutcome::Continue));
    assert_eq!(
        launches.lock().unwrap().len(),
        2,
        "a fresh launch, not the retired worker"
    );
    let _ = std::fs::remove_dir_all(&state);
}
