//! S5.8 slice 9: the frontend reconciler over stdlib fakes (no HAProxy on the builder), the production applier's disk
//! half with a fake `haproxy -c` script, and the production source's fetch over a fake CP-023 route and storage.
//!
//! The rendering is SEAM-12's golden fixture `schemas/config/fixtures/haproxy/one-endpoint-three-members.cfg` (frontend
//! `fe-01`, ingress revision 17, the readiness pem of its group), the independent oracle of a lint-clean text.
//!
//! - ALLOW: a new digest is checked, written, checked by the binary, installed, reloaded and recorded; the same digest
//!   is a no-op; after a restart the persisted record with the same installed file gives no reload; a wiped install
//!   re-applies; a reload failure leaves `applied` as it was and the next pass applies.
//! - DENY (each: no write, no reload, the old file kept): a lint failure, a digest mismatch, a header for another
//!   frontend or revision, a `crt` of another group, a missing pem, a missing CA, an unverifiable file, a failed check.
//! - Every fetch is audited once (served or failed), naming no principal.
//! - The production fetch sends no principal or scope field; a nested request other than the one read is a violation,
//!   nothing relayed; the one read is relayed under CP-023's origin; the answer is strictly `{text, digest, revision}`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use nv_stx_mgmt_api::dispatch::{DispatchResponse, PathParam, ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::{HandlerRole, ProviderOrigin};

use super::production::{self, Cp023Source, DiskApply, INNER_GET, decode_answer, nested_refusal};
use super::*;
use crate::mgmt::cluster_session::{SccFailure, StorageScc};

const FIXTURE: &str =
    include_str!("../../../../schemas/config/fixtures/haproxy/one-endpoint-three-members.cfg");
const GROUP: &str = "ig_2vbddnpptvbddnpptvbddnpptv";
const PEM: &str =
    "/var/lib/nv-stx/keys/frontend/ig_2vbddnpptvbddnpptvbddnpptv/readiness-client.pem";
const CA: &str = "/var/lib/nv-stx/keys/frontend/trust/service-ca.pem";

fn binding() -> Binding {
    Binding {
        group: IngressGroupId::parse_text(GROUP).unwrap(),
        frontend: Token::new("fe-01").unwrap(),
    }
}

fn fetched(text: &str, revision: u64) -> Fetched {
    Fetched {
        text: text.to_owned(),
        digest: sha256_hex(text.as_bytes()),
        revision,
    }
}

/// The fixture at another revision (the header carries it).
fn at_revision(revision: u64) -> String {
    FIXTURE.replace(
        "ingress revision 17,",
        &format!("ingress revision {revision},"),
    )
}

struct Source(RefCell<Vec<Result<Fetched, FetchError>>>);

impl Source {
    fn of(r: Vec<Result<Fetched, FetchError>>) -> Self {
        Self(RefCell::new(r))
    }
}

impl FrontendSource for Source {
    fn fetch(&self) -> Result<Fetched, FetchError> {
        self.0.borrow_mut().remove(0)
    }
}

/// The disk, check and helper, in memory.
#[derive(Default)]
struct Disk {
    present: RefCell<BTreeSet<String>>,
    unverifiable: RefCell<BTreeSet<String>>,
    installed: RefCell<Option<String>>,
    candidate: RefCell<Option<String>>,
    applied: RefCell<Option<Applied>>,
    check_fails: Cell<bool>,
    reload_fails: Cell<bool>,
    writes: Cell<u32>,
    checks: Cell<u32>,
    reloads: Cell<u32>,
}

impl Disk {
    fn with_files() -> Self {
        let d = Disk::default();
        d.present
            .borrow_mut()
            .extend([PEM.to_owned(), CA.to_owned()]);
        d
    }
}

impl Apply for &Disk {
    fn file_present(&self, path: &str) -> Result<bool, String> {
        if self.unverifiable.borrow().contains(path) {
            return Err("permission denied".into());
        }
        Ok(self.present.borrow().contains(path))
    }
    fn installed_digest(&self) -> Option<String> {
        self.installed
            .borrow()
            .as_ref()
            .map(|t| sha256_hex(t.as_bytes()))
    }
    fn write_new(&self, text: &str) -> Result<(), String> {
        self.writes.set(self.writes.get() + 1);
        *self.candidate.borrow_mut() = Some(text.to_owned());
        Ok(())
    }
    fn check_new(&self) -> Result<(), String> {
        self.checks.set(self.checks.get() + 1);
        if self.check_fails.get() {
            Err("exit status: 1".into())
        } else {
            Ok(())
        }
    }
    fn discard_new(&self) {
        *self.candidate.borrow_mut() = None;
    }
    fn install_new(&self) -> Result<(), String> {
        let c = self.candidate.borrow_mut().take().ok_or("no candidate")?;
        *self.installed.borrow_mut() = Some(c);
        Ok(())
    }
    fn reload(&self) -> Result<(), String> {
        self.reloads.set(self.reloads.get() + 1);
        if self.reload_fails.get() {
            Err("the helper refused".into())
        } else {
            Ok(())
        }
    }
    fn read_applied(&self) -> Option<Applied> {
        self.applied.borrow().clone()
    }
    fn write_applied(&self, a: &Applied) -> Result<(), String> {
        *self.applied.borrow_mut() = Some(a.clone());
        Ok(())
    }
}

/// Every audit record: (outcome, revision).
#[derive(Default)]
struct Audit(RefCell<Vec<(String, Option<u64>)>>);

impl FetchAudit for &Audit {
    fn fetched(&self, b: &Binding, outcome: FetchOutcome<'_>) {
        assert_eq!(*b, binding());
        self.0.borrow_mut().push(match outcome {
            FetchOutcome::Served { revision, .. } => ("served".into(), Some(revision)),
            FetchOutcome::Failed(_) => ("failed".into(), None),
        });
    }
}

fn reconciler<'a>(
    source: Source,
    disk: &'a Disk,
    audit: &'a Audit,
) -> Reconciler<Source, &'a Disk, &'a Audit> {
    Reconciler {
        binding: binding(),
        source,
        apply: disk,
        audit,
    }
}

#[test]
fn s58r_fixture_names_the_bound_group_files() {
    assert_eq!(readiness_client_pem(&binding().group), PEM);
    assert_eq!(READINESS_CA_FILE, CA);
    assert_eq!(nv_stx_net::haproxy::lint(FIXTURE), Ok(()));
}

/// ALLOW: a new digest is applied (check, write, binary check, install, reload, record); the same digest next pass is
/// a no-op.
#[test]
fn s58r_apply_on_a_new_digest_then_no_op_on_the_same() {
    let disk = Disk::with_files();
    let audit = Audit::default();
    let r = reconciler(
        Source::of(vec![Ok(fetched(FIXTURE, 17)), Ok(fetched(FIXTURE, 17))]),
        &disk,
        &audit,
    );
    assert_eq!(r.pass(), Pass::Applied { revision: 17 });
    assert_eq!(disk.installed.borrow().as_deref(), Some(FIXTURE));
    assert_eq!(
        (disk.writes.get(), disk.checks.get(), disk.reloads.get()),
        (1, 1, 1)
    );
    assert_eq!(
        *disk.applied.borrow(),
        Some(Applied {
            revision: "17".into(),
            digest: sha256_hex(FIXTURE.as_bytes())
        })
    );
    assert_eq!(r.pass(), Pass::Unchanged);
    assert_eq!(
        (disk.writes.get(), disk.checks.get(), disk.reloads.get()),
        (1, 1, 1)
    );
    assert_eq!(
        *audit.0.borrow(),
        [
            ("served".to_owned(), Some(17)),
            ("served".to_owned(), Some(17))
        ]
    );
}

/// A refused pass: nothing written, checked or reloaded, the old file and record kept.
fn refused(disk: &Disk, f: Fetched, want: impl Fn(&Refusal) -> bool) {
    let old = at_revision(16);
    *disk.installed.borrow_mut() = Some(old.clone());
    *disk.applied.borrow_mut() = Some(Applied {
        revision: "16".into(),
        digest: sha256_hex(old.as_bytes()),
    });
    let audit = Audit::default();
    let rev = f.revision;
    let r = reconciler(Source::of(vec![Ok(f)]), disk, &audit);
    match r.pass() {
        Pass::Refused { revision, reason } => {
            assert_eq!(revision, rev);
            assert!(want(&reason), "{reason:?}");
        }
        p => panic!("not refused: {p:?}"),
    }
    assert_eq!(disk.writes.get(), 0, "written");
    assert_eq!(disk.reloads.get(), 0, "reloaded");
    assert_eq!(disk.installed.borrow().as_deref(), Some(old.as_str()));
    assert_eq!(disk.applied.borrow().as_ref().unwrap().revision, "16");
    assert_eq!(audit.0.borrow().len(), 1);
}

#[test]
fn s58r_refuse_a_lint_failure() {
    let bad = FIXTURE.replace("balance roundrobin", "balance source");
    refused(&Disk::with_files(), fetched(&bad, 17), |r| {
        matches!(r, Refusal::Lint(_))
    });
}

#[test]
fn s58r_refuse_a_digest_mismatch() {
    let mut f = fetched(FIXTURE, 17);
    f.digest = sha256_hex(b"another text");
    refused(&Disk::with_files(), f, |r| *r == Refusal::DigestMismatch);
}

#[test]
fn s58r_refuse_a_header_for_another_frontend_or_revision() {
    refused(&Disk::with_files(), fetched(FIXTURE, 18), |r| {
        *r == Refusal::Header
    });
    let other = FIXTURE.replace("# frontend fe-01,", "# frontend fe-02,");
    refused(&Disk::with_files(), fetched(&other, 17), |r| {
        *r == Refusal::Header
    });
}

#[test]
fn s58r_refuse_a_crt_of_another_group() {
    let other = FIXTURE.replace(GROUP, "ig_aaaaaaaaaaaaaaaaaaaaaaaaaa");
    refused(
        &Disk::with_files(),
        fetched(&other, 17),
        |r| matches!(r, Refusal::ForeignFile(p) if p.contains("ig_aaaa")),
    );
}

#[test]
fn s58r_refuse_a_missing_pem_or_ca_or_an_unverifiable_file() {
    let disk = Disk::with_files();
    disk.present.borrow_mut().remove(PEM);
    refused(&disk, fetched(FIXTURE, 17), |r| {
        *r == Refusal::MissingFile(PEM.into())
    });
    let disk = Disk::with_files();
    disk.present.borrow_mut().remove(CA);
    refused(&disk, fetched(FIXTURE, 17), |r| {
        *r == Refusal::MissingFile(CA.into())
    });
    let disk = Disk::with_files();
    disk.unverifiable.borrow_mut().insert(PEM.into());
    refused(&disk, fetched(FIXTURE, 17), |r| {
        matches!(r, Refusal::Unverifiable(_))
    });
}

/// DENY: the binary's check fails: the candidate is discarded, nothing installed or reloaded, the old file kept.
#[test]
fn s58r_refuse_a_check_failure() {
    let disk = Disk::with_files();
    disk.check_fails.set(true);
    let old = at_revision(16);
    *disk.installed.borrow_mut() = Some(old.clone());
    let audit = Audit::default();
    let r = reconciler(Source::of(vec![Ok(fetched(FIXTURE, 17))]), &disk, &audit);
    assert!(matches!(
        r.pass(),
        Pass::Refused {
            revision: 17,
            reason: Refusal::Check(_)
        }
    ));
    assert_eq!(disk.checks.get(), 1);
    assert_eq!(disk.reloads.get(), 0);
    assert!(
        disk.candidate.borrow().is_none(),
        "the candidate is discarded"
    );
    assert_eq!(disk.installed.borrow().as_deref(), Some(old.as_str()));
    assert!(disk.applied.borrow().is_none());
}

/// A reload failure leaves `applied` unchanged; the next pass retries and applies.
#[test]
fn s58r_a_reload_failure_leaves_applied_and_the_next_pass_retries() {
    let disk = Disk::with_files();
    let old = Applied {
        revision: "16".into(),
        digest: sha256_hex(at_revision(16).as_bytes()),
    };
    *disk.installed.borrow_mut() = Some(at_revision(16));
    *disk.applied.borrow_mut() = Some(old.clone());
    disk.reload_fails.set(true);
    let audit = Audit::default();
    let r = reconciler(
        Source::of(vec![Ok(fetched(FIXTURE, 17)), Ok(fetched(FIXTURE, 17))]),
        &disk,
        &audit,
    );
    assert!(matches!(r.pass(), Pass::ReloadFailed { revision: 17, .. }));
    assert_eq!(*disk.applied.borrow(), Some(old));
    disk.reload_fails.set(false);
    assert_eq!(r.pass(), Pass::Applied { revision: 17 });
    assert_eq!(disk.reloads.get(), 2);
    assert_eq!(disk.applied.borrow().as_ref().unwrap().revision, "17");
}

/// After a restart (a new reconciler over the persisted state), the same digest with the file installed gives no
/// reload; a wiped install of the same digest re-applies.
#[test]
fn s58r_after_a_restart_the_same_digest_gives_no_reload() {
    let disk = Disk::with_files();
    *disk.installed.borrow_mut() = Some(FIXTURE.to_owned());
    *disk.applied.borrow_mut() = Some(Applied {
        revision: "17".into(),
        digest: sha256_hex(FIXTURE.as_bytes()),
    });
    let audit = Audit::default();
    let r = reconciler(Source::of(vec![Ok(fetched(FIXTURE, 17))]), &disk, &audit);
    assert_eq!(r.pass(), Pass::Unchanged);
    assert_eq!((disk.writes.get(), disk.reloads.get()), (0, 0));
    // the installed file is gone (a wiped directory): the same digest is applied again
    *disk.installed.borrow_mut() = None;
    let r = reconciler(Source::of(vec![Ok(fetched(FIXTURE, 17))]), &disk, &audit);
    assert_eq!(r.pass(), Pass::Applied { revision: 17 });
    assert_eq!(disk.reloads.get(), 1);
}

/// A failed fetch changes nothing and is audited.
#[test]
fn s58r_a_failed_fetch_changes_nothing_and_is_audited() {
    let disk = Disk::with_files();
    let audit = Audit::default();
    let r = reconciler(
        Source::of(vec![Err(FetchError::Refused(
            "ERR_CONCEALED_NOT_FOUND".into(),
        ))]),
        &disk,
        &audit,
    );
    assert!(matches!(
        r.pass(),
        Pass::FetchFailed(FetchError::Refused(_))
    ));
    assert_eq!((disk.writes.get(), disk.reloads.get()), (0, 0));
    assert_eq!(*audit.0.borrow(), [("failed".to_owned(), None)]);
}

// ---- the production applier's disk half, with a fake `haproxy -c` ----

fn tmp(tag: &str) -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "s58r-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A fake check binary: a shell script that records its argv and exits `code`.
fn script(dir: &std::path::Path, code: i32) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let p = dir.join(format!("haproxy-{code}"));
    std::fs::write(
        &p,
        format!(
            "#!/bin/sh\necho \"$@\" > {}/argv\nexit {code}\n",
            dir.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn disk_apply(dir: &std::path::Path, haproxy: std::path::PathBuf) -> DiskApply {
    DiskApply {
        dir: dir.join("services/frontend"),
        haproxy,
        queue: dir.join("queue"),
        results: dir.join("results"),
        node: nv_stx_types::id::NodeId::from_bytes([1; 16]).unwrap(),
        // no journal sequence: the reload asks nothing (fail closed)
        inputs: Arc::new(|| (None, None)),
        reload_wait: std::time::Duration::from_millis(10),
    }
}

/// ALLOW: the candidate is written, the configured binary runs `-c -f <candidate>` and passes, the rename installs it,
/// `applied.json` round-trips. DENY: a failing binary refuses the candidate; a missing binary refuses; a reload without
/// a journal sequence asks nothing.
#[test]
fn s58r_disk_apply_writes_checks_with_the_configured_binary_and_installs() {
    let d = tmp("disk");
    let ok = disk_apply(&d, script(&d, 0));
    ok.write_new(FIXTURE).unwrap();
    ok.check_new().unwrap();
    let argv = std::fs::read_to_string(d.join("argv")).unwrap();
    assert_eq!(
        argv.trim(),
        format!(
            "-c -f {}",
            d.join("services/frontend/haproxy.cfg.new").display()
        )
    );
    ok.install_new().unwrap();
    assert_eq!(ok.installed_digest(), Some(sha256_hex(FIXTURE.as_bytes())));
    assert!(!d.join("services/frontend/haproxy.cfg.new").exists());
    let a = Applied {
        revision: "17".into(),
        digest: sha256_hex(FIXTURE.as_bytes()),
    };
    ok.write_applied(&a).unwrap();
    assert_eq!(ok.read_applied(), Some(a));
    let bad = disk_apply(&d, script(&d, 1));
    bad.write_new("x").unwrap();
    assert!(bad.check_new().is_err());
    bad.discard_new();
    assert!(!d.join("services/frontend/haproxy.cfg.new").exists());
    assert!(disk_apply(&d, d.join("absent")).check_new().is_err());
    assert!(ok.reload().unwrap_err().contains("fail closed"));
    // the installed file is the checked one, untouched by the refused candidate
    assert_eq!(
        std::fs::read_to_string(d.join("services/frontend/haproxy.cfg")).unwrap(),
        FIXTURE
    );
    assert_eq!(ok.file_present(d.join("argv").to_str().unwrap()), Ok(true));
    assert_eq!(ok.file_present(d.join("nope").to_str().unwrap()), Ok(false));
    let _ = std::fs::remove_dir_all(&d);
}

// ---- the production source ----

const CLUSTER: [u8; 16] = [0x0c; 16];

fn cluster() -> nv_stx_types::id::ClusterId {
    nv_stx_types::id::ClusterId::from_bytes(CLUSTER).unwrap()
}

/// The one read CP-023 sends for the internal op, for request `id`.
fn read(id: &[u8; 16]) -> DispatchRequest {
    DispatchRequest {
        request_id: id.to_vec(),
        operation: INNER_GET.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::System as i32,
            id: CLUSTER.to_vec(),
        }],
        path_params: vec![PathParam {
            name: "ingress_group_id".into(),
            value: GROUP.into(),
        }],
        deadline_unix_ms: u64::MAX,
        ..DispatchRequest::default()
    }
}

/// DENY: a nested request other than the one read (another operation, another request ID, a principal, a key, field
/// 3, field 14, another chain, a query, a body, two parameters) is refused; ALLOW: the read.
#[test]
fn s58r_the_relay_admits_only_the_internal_ops_one_read() {
    let id = [0x41; 16];
    let enc = |r: &DispatchRequest| prost::Message::encode_to_vec(r);
    assert_eq!(nested_refusal(&enc(&read(&id)), &id, &cluster()), None);
    let principal = nv_stx_mgmt_api::dispatch::PrincipalContext {
        principal_id: vec![0x5a; 16],
        kind: nv_stx_mgmt_api::dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: Vec::new(),
        credential_id: vec![0x6c; 16],
        credential_generation: 1,
        authority: None,
    };
    let bad = [
        DispatchRequest {
            operation: "metadata.ingress_group.put".into(),
            ..read(&id)
        },
        DispatchRequest {
            request_id: vec![0x42; 16],
            ..read(&id)
        },
        DispatchRequest {
            principal: Some(principal),
            ..read(&id)
        },
        DispatchRequest {
            principal_state_generation: 7,
            ..read(&id)
        },
        DispatchRequest {
            authority: Some(nv_stx_mgmt_api::dispatch::AuthorityScope {
                kind: nv_stx_mgmt_api::dispatch::AuthorityKind::Cluster as i32,
                id: CLUSTER.to_vec(),
            }),
            ..read(&id)
        },
        DispatchRequest {
            target_chain: vec![ScopeRef {
                kind: ScopeKind::System as i32,
                id: vec![0x0d; 16],
            }],
            ..read(&id)
        },
        DispatchRequest {
            query: vec![PathParam {
                name: "frontend".into(),
                value: "fe-02".into(),
            }],
            ..read(&id)
        },
        DispatchRequest {
            body: b"{}".to_vec(),
            ..read(&id)
        },
        DispatchRequest {
            if_match: Some(1),
            ..read(&id)
        },
    ];
    for r in bad {
        assert!(nested_refusal(&enc(&r), &id, &cluster()).is_some(), "{r:?}");
    }
    assert!(nested_refusal(b"\xff\xff", &id, &cluster()).is_some());
}

/// The nested request a fake route makes for a request ID.
type MakeNested = Box<dyn Fn(&[u8; 16]) -> DispatchRequest + Send>;

/// A fake CP-023 route: records the request, then makes `nested` through the relay and answers `answer`.
struct Route {
    seen: Mutex<Vec<DispatchRequest>>,
    nested: Mutex<Option<MakeNested>>,
    relayed: Mutex<Vec<NestedAnswerKind>>,
    answer: DispatchResponse,
}

#[derive(Debug, PartialEq, Eq)]
enum NestedAnswerKind {
    Ok,
    Err,
    Violation,
}

impl InternalRoute for Route {
    fn internal(
        &self,
        request: &DispatchRequest,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure> {
        self.seen.lock().unwrap().push(request.clone());
        if let Some(make) = self.nested.lock().unwrap().as_ref() {
            let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap();
            let body = prost::Message::encode_to_vec(&make(&id));
            let ids = nv_stx_extension_api::provider_channel::host::DispatchIds::new(
                nv_stx_errors::ReconcileRef::Operation {
                    operation_id: u128::from_be_bytes(id),
                },
                [0; 32],
            )
            .unwrap();
            let a = relay(
                &[0x5e; 32],
                NestedRequest {
                    family: 0,
                    method: nv_stx_mgmt_api::dispatch::METHOD_METADATA_DISPATCH,
                    body: &body,
                    deadline: std::time::Duration::from_secs(1),
                    ids,
                },
            );
            self.relayed.lock().unwrap().push(match a {
                NestedAnswer::Respond(Ok(_)) => NestedAnswerKind::Ok,
                NestedAnswer::Respond(Err(_)) => NestedAnswerKind::Err,
                _ => NestedAnswerKind::Violation,
            });
        }
        Ok(self.answer.clone())
    }
}

/// Storage: records each relay's origin.
#[derive(Default)]
struct Storage(Mutex<Vec<ProviderOrigin>>);

impl StorageScc for Storage {
    fn dispatch(
        &self,
        _: HandlerRole,
        _: &DispatchRequest,
    ) -> Result<DispatchResponse, SccFailure> {
        panic!("the internal op never dispatches under the agent's own origin")
    }
    fn forward(
        &self,
        handler: HandlerRole,
        _: &[u8; 16],
        _: &[u8],
        origin: ProviderOrigin,
    ) -> Result<DispatchResponse, SccFailure> {
        assert_eq!(handler, HandlerRole::Metadata);
        self.0.lock().unwrap().push(origin);
        Ok(DispatchResponse {
            status: 200,
            body: Vec::new(),
            etag_revision: Some(1),
            audit_ref: Vec::new(),
        })
    }
}

fn answer_200() -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: serde_json::json!({
            "text": FIXTURE,
            "digest": sha256_hex(FIXTURE.as_bytes()),
            "revision": "17",
        })
        .to_string()
        .into_bytes(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

/// ALLOW: the fetch sends exactly the internal op with field 3 = this cluster and nothing else (no principal, chain,
/// parameter, query, key or body), relays the one read under origin (0x0101, cp-023, the session's digest) and returns
/// the rendering. DENY: a nested request for another group's scope or with a principal is a violation, nothing relayed.
#[test]
fn s58r_the_production_fetch_carries_no_principal_and_relays_only_the_read() {
    let storage = Arc::new(Storage::default());
    let route = Arc::new(Route {
        seen: Mutex::new(Vec::new()),
        nested: Mutex::new(Some(Box::new(read))),
        relayed: Mutex::new(Vec::new()),
        answer: answer_200(),
    });
    let src = Cp023Source {
        route: Arc::clone(&route) as Arc<dyn InternalRoute>,
        storage: Arc::clone(&storage) as Arc<dyn StorageScc>,
        cluster: cluster(),
    };
    let f = src.fetch().unwrap();
    assert_eq!(f, fetched(FIXTURE, 17));
    let seen = route.seen.lock().unwrap();
    let [req] = seen.as_slice() else {
        panic!("one request")
    };
    assert_eq!(
        req.operation,
        nv_stx_mgmt_api::dispatch::OPERATION_FRONTEND_CONFIG_INTERNAL
    );
    assert!(req.principal.is_none() && req.idempotency.is_none());
    assert!(req.target_chain.is_empty() && req.path_params.is_empty() && req.query.is_empty());
    assert!(req.body.is_empty() && req.if_match.is_none());
    assert_eq!(req.principal_state_generation, 0);
    assert_eq!(req.authority.as_ref().unwrap().id, CLUSTER.to_vec());
    drop(seen);
    assert_eq!(*route.relayed.lock().unwrap(), [NestedAnswerKind::Ok]);
    let origins = storage.0.lock().unwrap();
    assert_eq!(origins.len(), 1);
    assert_eq!(origins[0].provider, "cp-023");
    assert_eq!(
        origins[0].provider_code,
        nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH
    );
    assert_eq!(origins[0].release_digest, vec![0x5e; 32]);
    drop(origins);
    // DENY: another scope, or a principal, in the nested read
    for make in [
        Box::new(|id: &[u8; 16]| DispatchRequest {
            target_chain: vec![ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: vec![0x61; 16],
            }],
            ..read(id)
        }) as MakeNested,
        Box::new(|id: &[u8; 16]| DispatchRequest {
            principal_state_generation: 3,
            ..read(id)
        }),
    ] {
        let storage = Arc::new(Storage::default());
        let route = Arc::new(Route {
            seen: Mutex::new(Vec::new()),
            nested: Mutex::new(Some(make)),
            relayed: Mutex::new(Vec::new()),
            answer: answer_200(),
        });
        let src = Cp023Source {
            route: Arc::clone(&route) as Arc<dyn InternalRoute>,
            storage: Arc::clone(&storage) as Arc<dyn StorageScc>,
            cluster: cluster(),
        };
        let _ = src.fetch();
        assert_eq!(
            *route.relayed.lock().unwrap(),
            [NestedAnswerKind::Violation]
        );
        assert!(storage.0.lock().unwrap().is_empty(), "nothing relayed");
    }
}

/// The answer is strictly `{text, digest, revision}`: an extra field, a bad digest or revision is malformed; a problem
/// is its code.
#[test]
fn s58r_the_answer_is_strict() {
    assert_eq!(decode_answer(&answer_200()).unwrap(), fetched(FIXTURE, 17));
    let with = |v: serde_json::Value| DispatchResponse {
        body: v.to_string().into_bytes(),
        ..answer_200()
    };
    let d = sha256_hex(FIXTURE.as_bytes());
    for v in [
        serde_json::json!({"text": FIXTURE, "digest": d, "revision": "17", "frontend": "fe-01"}),
        serde_json::json!({"text": FIXTURE, "digest": "AB", "revision": "17"}),
        serde_json::json!({"text": FIXTURE, "digest": d, "revision": "017"}),
        serde_json::json!({"text": FIXTURE, "digest": d, "revision": "0"}),
        serde_json::json!({"text": FIXTURE, "digest": d}),
    ] {
        assert!(
            matches!(
                decode_answer(&with(v.clone())),
                Err(FetchError::Malformed(_))
            ),
            "{v}"
        );
    }
    let problem = DispatchResponse {
        status: 404,
        body: br#"{"detail_code":"ERR_CONCEALED_NOT_FOUND"}"#.to_vec(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    assert_eq!(
        decode_answer(&problem),
        Err(FetchError::Refused("ERR_CONCEALED_NOT_FOUND".into()))
    );
    let _ = production::CONFIG_FILE;
}
