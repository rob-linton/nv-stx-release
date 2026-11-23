//! S5.8 slice 9: the frontend reconciler over stdlib fakes (no HAProxy on the builder), the production applier on a
//! real directory with a fake helper, the J1 change record against the SEAM-18 goldens and a real host journal, and the
//! production source's fetch over a fake CP-023 route and storage.
//!
//! The rendering is SEAM-12's golden fixture `schemas/config/fixtures/haproxy/one-endpoint-three-members.cfg` (frontend
//! `fe-01`, ingress revision 17, the readiness pem of its group), the independent oracle of a lint-clean text.
//!
//! - ALLOW: a new digest is checked, written as `haproxy.cfg.new`, reloaded and recorded; the same digest is a no-op;
//!   after a restart the persisted record gives no reload. On disk: a pem of mode 0000 in a directory of mode 0100
//!   (traverse only) passes the existence check, which proves no read and no list (XO ruling R1); a Reload success
//!   marks applied.
//! - DENY (each: nothing reloaded, the old configuration and record kept): a lint failure, a digest mismatch, a header
//!   for another frontend or revision, a `crt` of another group, a missing pem or CA (in memory and on disk), an
//!   unverifiable file; a Reload failure leaves `haproxy.cfg` byte-identical and `applied.json` unchanged.
//! - Audit (XO ruling R2): a change emits one record; a repeated identical refusal emits none; unchanged polls emit
//!   none and are counted; an unwritten record is retried; every refusal code is registered; the record's bytes are
//!   the SEAM-18 reference's goldens; the record lands in the host journal as a J1 event.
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
use std::path::{Path, PathBuf};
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

fn applied_at(text: &str, revision: u64) -> Applied {
    Applied {
        revision: revision.to_string(),
        digest: sha256_hex(text.as_bytes()),
    }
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

/// The disk and the helper, in memory. `live` is what HAProxy runs: a successful reload installs the candidate (the
/// unit's ExecReload), a failed one leaves it.
#[derive(Default)]
struct Disk {
    present: RefCell<BTreeSet<String>>,
    unverifiable: RefCell<BTreeSet<String>>,
    live: RefCell<Option<String>>,
    candidate: RefCell<Option<String>>,
    applied: RefCell<Option<Applied>>,
    reload_fails: Cell<bool>,
    writes: Cell<u32>,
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

    /// Revision `revision` of the fixture live and recorded.
    fn running(revision: u64) -> Self {
        let d = Self::with_files();
        *d.live.borrow_mut() = Some(at_revision(revision));
        *d.applied.borrow_mut() = Some(applied_at(&at_revision(revision), revision));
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
    fn write_new(&self, text: &str) -> Result<(), String> {
        self.writes.set(self.writes.get() + 1);
        *self.candidate.borrow_mut() = Some(text.to_owned());
        Ok(())
    }
    fn discard_new(&self) {
        *self.candidate.borrow_mut() = None;
    }
    fn reload(&self) -> Result<(), String> {
        self.reloads.set(self.reloads.get() + 1);
        if self.reload_fails.get() {
            return Err("the helper refused".into());
        }
        let c = self.candidate.borrow_mut().take().ok_or("no candidate")?;
        *self.live.borrow_mut() = Some(c);
        Ok(())
    }
    fn read_applied(&self) -> Option<Applied> {
        self.applied.borrow().clone()
    }
    fn write_applied(&self, a: &Applied) -> Result<(), String> {
        *self.applied.borrow_mut() = Some(a.clone());
        Ok(())
    }
}

/// Every audit record, and whether the next writes fail.
#[derive(Default)]
struct Audit {
    records: RefCell<Vec<Change>>,
    fail: Cell<bool>,
}

impl ChangeAudit for &Audit {
    fn record(&self, b: &Binding, change: &Change) -> Result<(), String> {
        assert_eq!(*b, binding());
        if self.fail.get() {
            return Err("the journal is full".into());
        }
        self.records.borrow_mut().push(change.clone());
        Ok(())
    }
}

/// A reconciler over the fakes whose clock jumps an hour per reading, so every backoff has run out by the next pass
/// (the backoff tests use [`ManualClock`]).
fn reconciler<A: Apply>(source: Source, apply: A, audit: &Audit) -> Reconciler<Source, A, &Audit> {
    let n = Arc::new(std::sync::atomic::AtomicU64::new(0));
    Reconciler::new(binding(), source, apply, audit).with_timing(
        POLL,
        Arc::new(move || {
            std::time::Duration::from_secs(n.fetch_add(3600, std::sync::atomic::Ordering::SeqCst))
        }),
    )
}

/// The poll period of the fakes: node.toml's default.
const POLL: std::time::Duration = std::time::Duration::from_secs(5);

/// A clock the test advances: whole seconds since the origin.
#[derive(Clone, Default)]
struct ManualClock(Arc<std::sync::atomic::AtomicU64>);

impl ManualClock {
    fn clock(&self) -> Clock {
        let n = Arc::clone(&self.0);
        Arc::new(move || {
            std::time::Duration::from_secs(n.load(std::sync::atomic::Ordering::SeqCst))
        })
    }
    fn advance(&self, s: u64) {
        self.0.fetch_add(s, std::sync::atomic::Ordering::SeqCst);
    }
}

/// `n` fetches of the fixture at revision 17.
fn fetches(n: usize) -> Source {
    Source::of((0..n).map(|_| Ok(fetched(FIXTURE, 17))).collect())
}

#[test]
fn s58r_fixture_names_the_bound_group_files() {
    assert_eq!(readiness_client_pem(&binding().group), PEM);
    assert_eq!(READINESS_CA_FILE, CA);
    assert_eq!(nv_stx_net::haproxy::lint(FIXTURE), Ok(()));
}

/// ALLOW: a new digest is applied (checks, candidate, reload, record) and audited once; the same digest next pass is a
/// no-op, counted, not audited.
#[test]
fn s58r_apply_on_a_new_digest_then_no_op_on_the_same() {
    let disk = Disk::running(16);
    let audit = Audit::default();
    let mut r = reconciler(fetches(2), &disk, &audit);
    assert_eq!(
        r.pass(),
        Pass::Applied {
            prior: 16,
            revision: 17
        }
    );
    assert_eq!(disk.live.borrow().as_deref(), Some(FIXTURE));
    assert_eq!((disk.writes.get(), disk.reloads.get()), (1, 1));
    assert_eq!(*disk.applied.borrow(), Some(applied_at(FIXTURE, 17)));
    assert_eq!(r.pass(), Pass::Unchanged);
    assert_eq!((disk.writes.get(), disk.reloads.get()), (1, 1));
    assert_eq!(
        *audit.records.borrow(),
        [Change::Applied {
            prior: 16,
            revision: 17
        }]
    );
    assert_eq!(r.unchanged, 1);
}

/// A refused pass: nothing written or reloaded, the live configuration and the record kept, one audit record.
fn refused(disk: &Disk, f: Fetched, want: impl Fn(&Refusal) -> bool) {
    let old = at_revision(16);
    *disk.live.borrow_mut() = Some(old.clone());
    *disk.applied.borrow_mut() = Some(applied_at(&old, 16));
    let audit = Audit::default();
    let rev = f.revision;
    let mut r = reconciler(Source::of(vec![Ok(f)]), disk, &audit);
    match r.pass() {
        Pass::Refused { revision, reason } => {
            assert_eq!(revision, rev);
            assert!(want(&reason), "{reason:?}");
        }
        p => panic!("not refused: {p:?}"),
    }
    assert_eq!(disk.writes.get(), 0, "written");
    assert_eq!(disk.reloads.get(), 0, "reloaded");
    assert_eq!(disk.live.borrow().as_deref(), Some(old.as_str()));
    assert_eq!(disk.applied.borrow().as_ref().unwrap().revision, "16");
    assert!(
        matches!(audit.records.borrow().as_slice(), [Change::Refused { .. }]),
        "one refusal record"
    );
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

/// DENY: a missing pem or CA is refused; so is a file whose existence cannot be established.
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

/// A reload failure leaves the live configuration and `applied` unchanged and is audited; the next pass retries and
/// applies.
#[test]
fn s58r_a_reload_failure_leaves_applied_and_the_next_pass_retries() {
    let disk = Disk::running(16);
    let old = disk.applied.borrow().clone();
    disk.reload_fails.set(true);
    let audit = Audit::default();
    let mut r = reconciler(fetches(2), &disk, &audit);
    assert!(matches!(r.pass(), Pass::ReloadFailed { revision: 17, .. }));
    assert_eq!(*disk.applied.borrow(), old);
    assert_eq!(
        disk.live.borrow().as_deref(),
        Some(at_revision(16).as_str())
    );
    disk.reload_fails.set(false);
    assert_eq!(
        r.pass(),
        Pass::Applied {
            prior: 16,
            revision: 17
        }
    );
    assert_eq!(disk.reloads.get(), 2);
    assert_eq!(disk.applied.borrow().as_ref().unwrap().revision, "17");
    assert_eq!(
        *audit.records.borrow(),
        [
            Change::Refused {
                code: "ERR_DEPENDENCY_UNAVAILABLE"
            },
            Change::Applied {
                prior: 16,
                revision: 17
            }
        ]
    );
}

/// After a restart (a new reconciler over the persisted state) the recorded digest gives no reload; a record of
/// another digest re-applies.
#[test]
fn s58r_after_a_restart_the_same_digest_gives_no_reload() {
    let disk = Disk::running(17);
    let audit = Audit::default();
    let mut r = reconciler(fetches(1), &disk, &audit);
    assert_eq!(r.pass(), Pass::Unchanged);
    assert_eq!((disk.writes.get(), disk.reloads.get()), (0, 0));
    *disk.applied.borrow_mut() = Some(applied_at(&at_revision(16), 16));
    let mut r = reconciler(fetches(1), &disk, &audit);
    assert_eq!(
        r.pass(),
        Pass::Applied {
            prior: 16,
            revision: 17
        }
    );
    assert_eq!(disk.reloads.get(), 1);
}

/// A failed fetch changes nothing and is audited with CP-023's registered code.
#[test]
fn s58r_a_failed_fetch_changes_nothing_and_is_audited() {
    let disk = Disk::with_files();
    let audit = Audit::default();
    let mut r = reconciler(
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
    assert_eq!(
        *audit.records.borrow(),
        [Change::Refused {
            code: "ERR_CONCEALED_NOT_FOUND"
        }]
    );
}

// ---- the audit rule (XO ruling R2) ----

/// A change emits exactly one record: a new revision applied, then (a later render refused) the refusal.
#[test]
fn s58r_audit_a_change_emits_one_record() {
    let disk = Disk::running(16);
    let audit = Audit::default();
    let bad = at_revision(18).replace("balance roundrobin", "balance source");
    let mut r = reconciler(
        Source::of(vec![Ok(fetched(FIXTURE, 17)), Ok(fetched(&bad, 18))]),
        &disk,
        &audit,
    );
    r.pass();
    assert_eq!(audit.records.borrow().len(), 1);
    r.pass();
    assert_eq!(
        *audit.records.borrow(),
        [
            Change::Applied {
                prior: 16,
                revision: 17
            },
            Change::Refused {
                code: "NET_FRONTEND_RENDER_INVALID"
            }
        ]
    );
}

/// A repeated identical refusal emits none; another reason emits one; the first reason again (no longer the last
/// recorded) emits one.
#[test]
fn s58r_audit_a_repeated_identical_refusal_emits_none() {
    let disk = Disk::running(16);
    disk.present.borrow_mut().remove(PEM);
    let audit = Audit::default();
    let mut r = reconciler(fetches(3), &disk, &audit);
    for _ in 0..3 {
        assert!(matches!(
            r.pass(),
            Pass::Refused {
                reason: Refusal::MissingFile(_),
                ..
            }
        ));
    }
    assert_eq!(
        *audit.records.borrow(),
        [Change::Refused {
            code: "ERR_FAILED_PREREQUISITE"
        }]
    );
    let mut r2 = Reconciler {
        source: Source::of(vec![
            Err(FetchError::Unavailable("timeout 1".into())),
            Err(FetchError::Unavailable("timeout 2".into())),
            Ok(fetched(FIXTURE, 17)),
        ]),
        ..r
    };
    r2.pass();
    r2.pass();
    r2.pass();
    assert_eq!(
        *audit.records.borrow(),
        [
            Change::Refused {
                code: "ERR_FAILED_PREREQUISITE"
            },
            Change::Refused {
                code: "ERR_PROVIDER_UNAVAILABLE"
            },
            Change::Refused {
                code: "ERR_FAILED_PREREQUISITE"
            }
        ],
        "the varying detail of an unavailable fetch is one reason"
    );
}

/// Unchanged polls emit none; each is counted.
#[test]
fn s58r_audit_unchanged_polls_emit_none() {
    let disk = Disk::running(17);
    let audit = Audit::default();
    let mut r = reconciler(fetches(5), &disk, &audit);
    for _ in 0..5 {
        assert_eq!(r.pass(), Pass::Unchanged);
    }
    assert!(audit.records.borrow().is_empty());
    assert_eq!(r.unchanged, 5);
    assert_eq!((disk.writes.get(), disk.reloads.get()), (0, 0));
}

/// A record that could not be written is not taken as recorded: the same refusal next pass is recorded.
#[test]
fn s58r_audit_an_unwritten_record_is_retried() {
    let disk = Disk::running(16);
    disk.present.borrow_mut().remove(CA);
    let audit = Audit::default();
    audit.fail.set(true);
    let mut r = reconciler(fetches(3), &disk, &audit);
    r.pass();
    assert!(audit.records.borrow().is_empty());
    audit.fail.set(false);
    r.pass();
    r.pass();
    assert_eq!(audit.records.borrow().len(), 1);
}

/// Every refusal's code is a registered SEAM-20 code (the producer's check), never the ERR_INTERNAL fallback; an
/// unregistered CP-023 code is ERR_UNKNOWN_CODE.
#[test]
fn s58r_every_refusal_code_is_registered() {
    let refusals = [
        Refusal::Lint("x".into()),
        Refusal::DigestMismatch,
        Refusal::Header,
        Refusal::ForeignFile("p".into()),
        Refusal::MissingFile("p".into()),
        Refusal::Unverifiable("p".into()),
        Refusal::Write("e".into()),
    ];
    let mut passes: Vec<Pass> = refusals
        .into_iter()
        .map(|reason| Pass::Refused {
            revision: 1,
            reason,
        })
        .collect();
    passes.extend([
        Pass::ReloadFailed {
            revision: 1,
            reason: "x".into(),
        },
        Pass::FetchFailed(FetchError::Unavailable("x".into())),
        Pass::FetchFailed(FetchError::Refused("ERR_CONCEALED_NOT_FOUND".into())),
        Pass::FetchFailed(FetchError::Malformed("x")),
    ]);
    for p in &passes {
        let (_, code) = p.refusal().unwrap();
        assert!(
            nv_stx_errors::registry::lookup_name(code).is_some() && code != "ERR_INTERNAL",
            "{p:?}: {code}"
        );
    }
    let p = Pass::FetchFailed(FetchError::Refused("status 404".into()));
    assert_eq!(p.refusal().unwrap().1, "ERR_UNKNOWN_CODE");
    assert_eq!(Pass::Unchanged.refusal(), None);
}

/// The record's bytes equal the SEAM-18 reference's goldens (`tools/fixture-ref/telemetry/audit_ref.py`, an
/// independent encoder): the applied change and a refusal.
#[test]
fn s58r_the_change_record_matches_the_seam18_goldens() {
    const T0: i64 = 1_793_000_000_123_456_789;
    let node = {
        let mut b = [0u8; 16];
        b[..2].copy_from_slice(b"nd");
        b[15] = 1;
        b
    };
    let group = {
        let mut b = [0u8; 16];
        b[..2].copy_from_slice(b"ig");
        b[15] = 0x26;
        IngressGroupId::from_bytes(b).unwrap()
    };
    for (n, change, case) in [
        (
            120u8,
            Change::Applied {
                prior: 1,
                revision: 2,
            },
            "kind-mgt-frontend-config-internal-read",
        ),
        (
            121,
            Change::Refused {
                code: "NET_FRONTEND_RENDER_INVALID",
            },
            "mgt-frontend-config-internal-read-refused",
        ),
    ] {
        let mut eid = [0u8; 16];
        eid[0] = 0xA0;
        eid[1] = n;
        eid[15] = n;
        let ev = audit::event(eid, node, T0 + i64::from(n), &group, &change, None);
        assert_eq!(
            nv_stx_telemetry::audit::encode(&ev).unwrap(),
            vector(case),
            "{case}"
        );
    }
}

/// The hex of SEAM-18 golden `case`.
fn vector(case: &str) -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt"
    );
    let text = std::fs::read_to_string(path).expect("harness: the SEAM-18 vectors");
    let block = text
        .split(&format!("== {case}\n"))
        .nth(1)
        .and_then(|b| b.split("\n\n").next())
        .expect("harness: the case");
    let hex: String = block
        .lines()
        .filter_map(|l| l.strip_prefix("hex: "))
        .collect();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("harness: hex"))
        .collect()
}

/// The change record lands in the host journal as one J1 audit frame the SEAM-18 codec reads as this kind: actor the
/// system `agent`, no principal, target the bound group, the revisions, the development stamp when given.
#[test]
fn s58r_the_change_record_lands_in_the_host_journal() {
    use nv_stx_telemetry::audit::kinds::MGT_FRONTEND_CONFIG_INTERNAL_READ;
    use nv_stx_telemetry::audit::proto;

    let d = tmp("journal");
    let node = nv_stx_types::id::NodeId::from_bytes([0x4e; 16]).unwrap();
    let store =
        Mutex::new(crate::journal::store::Store::open_settled(&d, *node.as_bytes()).unwrap());
    let epoch = nv_stx_types::generation::DevelopmentEpoch::new(4).unwrap();
    production::write_change(
        &store,
        &node,
        7,
        &binding().group,
        &Change::Applied {
            prior: 16,
            revision: 17,
        },
        Some(epoch),
    )
    .unwrap();
    let j = store.lock().unwrap();
    let frames = j.frames();
    let audits: Vec<_> = frames
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .collect();
    assert_eq!(audits.len(), 1);
    let ev = nv_stx_telemetry::audit::decode(&audits[0].payload).unwrap();
    let ev = ev.event();
    assert_eq!(ev.kind_code, MGT_FRONTEND_CONFIG_INTERNAL_READ);
    assert_eq!(MGT_FRONTEND_CONFIG_INTERNAL_READ, 0x0007_0023);
    assert_eq!(
        ev.stream.as_ref().unwrap().stream_kind,
        proto::StreamKind::J1 as i32
    );
    assert!(matches!(
        ev.actor.as_ref().unwrap().actor,
        Some(proto::actor::Actor::System(ref s)) if s.service == "agent"
    ));
    let t = ev.target.as_ref().unwrap();
    assert_eq!(
        (t.resource_kind.as_str(), t.resource_id.as_slice()),
        ("ingress_group", binding().group.as_bytes().as_slice())
    );
    let rv = ev.revisions.as_ref().unwrap();
    assert_eq!((rv.old_revision, rv.new_revision), (16, 17));
    assert!(matches!(
        ev.mode.as_ref().unwrap().mode,
        Some(proto::mode_stamp::Mode::Development(ref m)) if m.epoch == 4
    ));
    drop(j);
    let _ = std::fs::remove_dir_all(&d);
}

// ---- the backoff (the XO's M1) ----

/// 1,000 identical failing passes (the helper refuses every Reload, as when HAProxy is stopped), one per 5 s poll of a
/// manual clock (83 simulated minutes), send a bounded number of Reloads and write a bounded number of candidates: the
/// backoff starts at the poll period, doubles per repeat and is capped at 5 minutes. Each Reload is one helper
/// request and so at most one result file. The bound, derived from the backoff alone: one first attempt, at most
/// ceil(log2(300 / 5)) = 6 doubling steps before the cap, then one attempt per 300 s of the 5,000 s, so at most
/// 1 + 6 + ceil(5000 / 300) = 24 (without the backoff: 1,000). One audit record: the reason never changes.
#[test]
fn s58r_backoff_bounds_reloads_over_1000_identical_failing_passes() {
    let disk = Disk::running(16);
    disk.reload_fails.set(true);
    let audit = Audit::default();
    let time = ManualClock::default();
    let mut r =
        Reconciler::new(binding(), fetches(1000), &disk, &audit).with_timing(POLL, time.clock());
    let mut backing_off = 0u32;
    for _ in 0..1000 {
        match r.pass() {
            Pass::ReloadFailed { revision: 17, .. } => {}
            Pass::BackingOff { revision: 17 } => backing_off += 1,
            p => panic!("unexpected pass {p:?}"),
        }
        time.advance(POLL.as_secs());
    }
    let reloads = disk.reloads.get();
    let bound = 1 + 6 + 5000u32.div_ceil(300);
    assert!(reloads <= bound, "{reloads} Reloads, bound {bound}");
    // the attempts at 0, 5, 15, 35, 75, 155, 315 s, then every 300 s: 22 by 4,995 s
    assert_eq!(reloads, 22, "the capped doubling schedule");
    assert_eq!(disk.writes.get(), reloads, "one candidate per attempt only");
    assert_eq!(backing_off, 1000 - reloads);
    assert_eq!(
        *disk.applied.borrow(),
        Some(applied_at(&at_revision(16), 16))
    );
    assert_eq!(
        *audit.records.borrow(),
        [Change::Refused {
            code: "ERR_DEPENDENCY_UNAVAILABLE"
        }]
    );
}

/// A change after failures resets the backoff: deep in the backoff of revision 17 (attempts at 0, 5, 15, 35, 75 and
/// 155 s; the next not before 315 s), revision 18 (another digest) arrives at 200 s and is attempted and applied on that
/// very pass. The success clears the backoff: revision 19 then fails and is attempted again one poll period later.
#[test]
fn s58r_backoff_resets_on_a_change_and_the_next_pass_reloads_at_once() {
    let disk = Disk::running(16);
    disk.reload_fails.set(true);
    let audit = Audit::default();
    let time = ManualClock::default();
    let mut list: Vec<Result<Fetched, FetchError>> =
        (0..40).map(|_| Ok(fetched(FIXTURE, 17))).collect();
    list.push(Ok(fetched(&at_revision(18), 18)));
    list.push(Ok(fetched(&at_revision(19), 19)));
    list.push(Ok(fetched(&at_revision(19), 19)));
    let mut r =
        Reconciler::new(binding(), Source::of(list), &disk, &audit).with_timing(POLL, time.clock());
    for _ in 0..40 {
        r.pass();
        time.advance(POLL.as_secs());
    }
    assert_eq!(disk.reloads.get(), 6, "attempts at 0, 5, 15, 35, 75, 155 s");
    disk.reload_fails.set(false);
    assert_eq!(
        r.pass(),
        Pass::Applied {
            prior: 16,
            revision: 18
        },
        "a new rendering is attempted at once"
    );
    assert_eq!(disk.reloads.get(), 7);
    assert_eq!(
        disk.live.borrow().as_deref(),
        Some(at_revision(18).as_str())
    );
    disk.reload_fails.set(true);
    time.advance(POLL.as_secs());
    assert!(matches!(r.pass(), Pass::ReloadFailed { revision: 19, .. }));
    time.advance(POLL.as_secs());
    assert!(
        matches!(r.pass(), Pass::ReloadFailed { revision: 19, .. }),
        "after a success the backoff restarts at the poll period"
    );
    assert_eq!(disk.reloads.get(), 9);
}

// ---- the production applier on a real directory, with a fake helper ----

fn tmp(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "s58r-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    // the store's audit directory is the sibling `<dir>.audit`, outside the directory: cleared too, or a later same-named
    // journal opens read-only beside its orphan audit- files (train evictions, 23 Nov 2026)
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&d));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A bed: the kit's frontend directory, the helper's queue and results, and (under `root`) the key files.
struct Bed {
    root: PathBuf,
}

impl Bed {
    fn new(tag: &str) -> Self {
        let root = tmp(tag);
        for d in ["services/frontend", "queue", "results"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        Self { root }
    }

    fn dir(&self) -> PathBuf {
        self.root.join("services/frontend")
    }

    /// `path` (absolute, as the rendering names it) under the bed's root.
    fn under(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    /// Creates the key file `path` with some bytes.
    fn key(&self, path: &str) {
        let p = self.under(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"not key material").unwrap();
    }

    fn apply(&self) -> DiskApply {
        DiskApply {
            dir: self.dir(),
            fs_root: self.root.clone(),
            queue: self.root.join("queue"),
            results: self.root.join("results"),
            node: nv_stx_types::id::NodeId::from_bytes([1; 16]).unwrap(),
            inputs: Arc::new(|| {
                (
                    Some(9),
                    Some(nv_stx_types::generation::DevelopmentEpoch::new(1).unwrap()),
                )
            }),
            reload_wait: std::time::Duration::from_secs(10),
        }
    }
}

/// The production applier by reference, so a test keeps it to read the disk after a pass.
impl Apply for &DiskApply {
    fn file_present(&self, path: &str) -> Result<bool, String> {
        (**self).file_present(path)
    }
    fn write_new(&self, text: &str) -> Result<(), String> {
        (**self).write_new(text)
    }
    fn discard_new(&self) {
        (**self).discard_new();
    }
    fn reload(&self) -> Result<(), String> {
        (**self).reload()
    }
    fn read_applied(&self) -> Option<Applied> {
        (**self).read_applied()
    }
    fn write_applied(&self, applied: &Applied) -> Result<(), String> {
        (**self).write_applied(applied)
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::process::Command::new("chmod")
            .args(["-R", "u+rwx"])
            .arg(&self.root)
            .status();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A fake `nv-stx-helper`: takes the one queued request, checks it is the frontend unit's Reload, and answers
/// `executed` after doing what the unit's ExecReload does (`mv haproxy.cfg.new haproxy.cfg`), or `refused` with the
/// live configuration untouched (the ExecReload's check refused the candidate). Returns the request it saw.
fn fake_helper(bed: &Bed, execute: bool) -> std::thread::JoinHandle<String> {
    let queue = bed.root.join("queue");
    let results = bed.root.join("results");
    let dir = bed.dir();
    std::thread::spawn(move || {
        let start = std::time::Instant::now();
        loop {
            let entry = std::fs::read_dir(&queue)
                .unwrap()
                .filter_map(Result::ok)
                .find(|e| e.file_name().to_string_lossy().ends_with(".json"));
            if let Some(e) = entry {
                let name = e.file_name();
                let req = std::fs::read_to_string(e.path()).unwrap();
                std::fs::remove_file(e.path()).unwrap();
                assert!(req.contains(nv_stx_config::helper::FRONTEND_UNIT), "{req}");
                assert!(req.contains("reload"), "{req}");
                let body = if execute {
                    std::fs::rename(dir.join("haproxy.cfg.new"), dir.join("haproxy.cfg")).unwrap();
                    r#"{"outcome":"executed","detail":"nv-stx-frontend.service reloaded"}"#
                } else {
                    r#"{"outcome":"refused","code":"DEP_UNIT_ACTION_FAILED","detail":"systemctl reload exit 1"}"#
                };
                let tmp = results.join("result.tmp");
                std::fs::write(&tmp, body).unwrap();
                std::fs::rename(&tmp, results.join(name)).unwrap();
                return req;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "harness: no request queued"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    })
}

/// ALLOW (XO ruling R1; same user, modes): the pem and the CA of mode 0000, each in a directory of mode 0100 (traverse
/// only, as the kit's `keys/frontend` 0710 is for the agent's group), pass the existence check. The oracle: as this
/// user a read of the pem and a listing of its directory both fail, so the check needed neither.
#[test]
fn s58r_allow_existence_check_with_a_mode_0000_pem_in_a_traverse_only_dir() {
    use std::os::unix::fs::PermissionsExt as _;
    let bed = Bed::new("stat");
    bed.key(PEM);
    bed.key(CA);
    let mode =
        |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    for f in [PEM, CA] {
        mode(&bed.under(f), 0o000);
    }
    let keys = bed.under("/var/lib/nv-stx/keys/frontend");
    for d in [
        bed.under(PEM).parent().unwrap().to_owned(),
        bed.under(CA).parent().unwrap().to_owned(),
        keys.clone(),
    ] {
        mode(&d, 0o100);
    }
    // the oracle: the modes bite for this user (a root run would read and list, and fail here)
    assert_eq!(
        std::fs::read(bed.under(PEM)).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied,
        "harness: the pem must be unreadable"
    );
    assert_eq!(
        std::fs::read_dir(&keys).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied,
        "harness: the directory must be unlistable"
    );
    let apply = bed.apply();
    assert_eq!(apply.file_present(PEM), Ok(true));
    assert_eq!(apply.file_present(CA), Ok(true));
    // and a whole pass over them applies (the fake helper executes the reload)
    let helper = fake_helper(&bed, true);
    let audit = Audit::default();
    let mut r = reconciler(fetches(1), &apply, &audit);
    assert_eq!(
        r.pass(),
        Pass::Applied {
            prior: 0,
            revision: 17
        }
    );
    helper.join().unwrap();
}

/// DENY: on disk, a missing pem or a missing CA is refused: nothing written, no request to the helper.
#[test]
fn s58r_deny_a_missing_pem_or_ca_on_disk() {
    for (present, missing) in [(CA, PEM), (PEM, CA)] {
        let bed = Bed::new("missing");
        bed.key(present);
        let apply = bed.apply();
        assert_eq!(apply.file_present(missing), Ok(false));
        let audit = Audit::default();
        let mut r = reconciler(fetches(1), &apply, &audit);
        assert_eq!(
            r.pass(),
            Pass::Refused {
                revision: 17,
                reason: Refusal::MissingFile(missing.into())
            }
        );
        assert!(
            !bed.dir().join("haproxy.cfg.new").exists(),
            "nothing written"
        );
        assert_eq!(
            std::fs::read_dir(bed.root.join("queue")).unwrap().count(),
            0,
            "nothing asked"
        );
    }
}

/// DENY: a Reload failure (the fake helper refuses, as when the ExecReload's check refuses the candidate) leaves
/// `haproxy.cfg` byte-identical and `applied.json` unchanged, records the refusal, and the next pass retries.
#[test]
fn s58r_deny_a_reload_failure_leaves_haproxy_cfg_and_applied_unchanged() {
    let bed = Bed::new("reload-refused");
    bed.key(PEM);
    bed.key(CA);
    let apply = bed.apply();
    let old = at_revision(16);
    std::fs::write(bed.dir().join("haproxy.cfg"), &old).unwrap();
    apply.write_applied(&applied_at(&old, 16)).unwrap();
    let applied_before = std::fs::read(bed.dir().join("applied.json")).unwrap();
    let helper = fake_helper(&bed, false);
    let audit = Audit::default();
    let mut r = reconciler(fetches(1), &apply, &audit);
    assert!(
        matches!(r.pass(), Pass::ReloadFailed { revision: 17, ref reason } if reason.contains("refused"))
    );
    let req = helper.join().unwrap();
    assert!(req.contains("nv-stx-frontend.service"));
    assert_eq!(
        std::fs::read(bed.dir().join("haproxy.cfg")).unwrap(),
        old.as_bytes(),
        "the live configuration"
    );
    assert_eq!(
        std::fs::read(bed.dir().join("applied.json")).unwrap(),
        applied_before,
        "applied"
    );
    assert_eq!(apply.read_applied(), Some(applied_at(&old, 16)));
    assert_eq!(
        *audit.records.borrow(),
        [Change::Refused {
            code: "ERR_DEPENDENCY_UNAVAILABLE"
        }]
    );
}

/// ALLOW: a Reload success marks applied. The agent wrote only `haproxy.cfg.new`; the live file is the unit's (the fake
/// helper's ExecReload `mv`).
#[test]
fn s58r_allow_a_reload_success_marks_applied() {
    let bed = Bed::new("reload-ok");
    bed.key(PEM);
    bed.key(CA);
    let apply = bed.apply();
    let old = at_revision(16);
    std::fs::write(bed.dir().join("haproxy.cfg"), &old).unwrap();
    apply.write_applied(&applied_at(&old, 16)).unwrap();
    let helper = fake_helper(&bed, true);
    let audit = Audit::default();
    let mut r = reconciler(fetches(1), &apply, &audit);
    assert_eq!(
        r.pass(),
        Pass::Applied {
            prior: 16,
            revision: 17
        }
    );
    helper.join().unwrap();
    assert_eq!(apply.read_applied(), Some(applied_at(FIXTURE, 17)));
    assert_eq!(
        std::fs::read_to_string(bed.dir().join("haproxy.cfg")).unwrap(),
        FIXTURE
    );
    assert_eq!(
        *audit.records.borrow(),
        [Change::Applied {
            prior: 16,
            revision: 17
        }]
    );
}

/// The applier writes only the candidate (never `haproxy.cfg`), needs the kit's directory (it creates none), and a
/// reload without a journal sequence or epoch asks nothing (fail closed). `applied.json` round-trips.
#[test]
fn s58r_disk_apply_writes_only_the_candidate() {
    let bed = Bed::new("disk");
    let apply = bed.apply();
    std::fs::write(bed.dir().join("haproxy.cfg"), "live").unwrap();
    apply.write_new(FIXTURE).unwrap();
    assert_eq!(
        std::fs::read_to_string(bed.dir().join("haproxy.cfg.new")).unwrap(),
        FIXTURE
    );
    assert_eq!(
        std::fs::read_to_string(bed.dir().join("haproxy.cfg")).unwrap(),
        "live"
    );
    apply.write_new("again").unwrap();
    assert_eq!(
        std::fs::read_to_string(bed.dir().join("haproxy.cfg.new")).unwrap(),
        "again"
    );
    apply.discard_new();
    assert!(!bed.dir().join("haproxy.cfg.new").exists());
    let a = applied_at(FIXTURE, 17);
    apply.write_applied(&a).unwrap();
    assert_eq!(apply.read_applied(), Some(a));
    let no_dir = DiskApply {
        dir: bed.root.join("absent"),
        ..bed.apply()
    };
    assert!(no_dir.write_new(FIXTURE).is_err());
    assert!(!bed.root.join("absent").exists(), "no directory created");
    let no_inputs = DiskApply {
        inputs: Arc::new(|| (None, None)),
        ..bed.apply()
    };
    assert!(no_inputs.reload().unwrap_err().contains("fail closed"));
    assert_eq!(
        std::fs::read_dir(bed.root.join("queue")).unwrap().count(),
        0
    );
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
}
