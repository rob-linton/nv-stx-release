//! S4.25 task 2: host method 0x000E `propose_mutation` (kind delete) through the real broker `BrokerSession` and a
//! real SDK worker over a `SOCK_SEQPACKET` pair, as `s85_state_fault_undelivered.rs` drives state calls. The job's
//! lease is a double that answers a one-row catalog snapshot and decides each proposal as the test sets it; what the
//! lease was asked and what the worker saw (written against the public SDK prelude only) are the oracles beside the
//! session's answer.
//!
//! ALLOW: with `mutation.propose:delete`, a job's proposal against its open snapshot reaches the lease with the key the
//! worker named, and the host's answer (applied, absent, refused with its code) reaches the worker; the delivery is the
//! worker's own answer. DENY: a proposal the host defers (`EXT_DEPENDENCY_UNAVAILABLE`) answers the delivery
//! undelivered whatever the worker answered, so the event is delivered again and nothing was deleted; without the
//! capability (only `mutation.propose:tag`, or none) the proposal is `EXT_CAPABILITY_DENIED` and the lease is never
//! asked; outside a job there is no job handle to propose with.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::net::UnixDatagram;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread;
use std::time::Duration;

use nv_stx_extension::broker::job::{CatalogPage, CatalogRow, JobLease, ProposalAnswer};
use nv_stx_extension::rpc::hello::BrokerOffer;
use nv_stx_extension::rpc::proto as bp;
use nv_stx_extension::rpc::session::{BrokerSession, HELLO_DEADLINE};
use nv_stx_extension::sandbox::peer::ExpectedPeer;
use nv_stx_extension_api::capability::{CapabilityName, CapabilitySet};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::HookId;
use nv_stx_plugin_sdk::prelude::*;
use nv_stx_plugin_sdk_rt::session::{self, Exit, WorkerConfig};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

const NONCE: [u8; 32] = [0x11; 32];
const DIGEST: [u8; 32] = [0x22; 32];

fn this_process() -> ExpectedPeer {
    ExpectedPeer {
        pid: rustix::process::getpid().as_raw_nonzero().get(),
        uid: rustix::process::getuid().as_raw(),
    }
}

fn offer() -> BrokerOffer {
    BrokerOffer {
        rpc_min: 1,
        rpc_max: 1,
        known_features: 0,
        required_features: 0,
        pinned_digest: DIGEST,
        launched_digest: DIGEST,
        spawn_nonce: NONCE,
        config: Default::default(),
    }
}

fn cfg() -> WorkerConfig {
    WorkerConfig {
        sdk_version: "0.1.0".to_owned(),
        entry: "propose-delete-test".to_owned(),
        features: 0,
        features_required: 0,
    }
}

fn hook() -> HookId {
    HookId::from_name("object.committed").unwrap()
}

fn ctx(id: u8) -> bp::InvocationContext {
    bp::InvocationContext {
        invocation_id: vec![id],
        hook: 0,
        binding_set_generation: 7,
        deadline_ms: 0,
        correlation: Vec::new(),
    }
}

fn committed(key: &str) -> bp::CommittedInput {
    bp::CommittedInput {
        bucket: "b1".to_owned(),
        key: key.to_owned(),
        size: 4096,
        content_type: "application/json".to_owned(),
        user_metadata: BTreeMap::new(),
        source_handle: Vec::new(),
        job_handle: Vec::new(),
        ..Default::default()
    }
}

// ---- the real SDK worker ----

/// What the worker saw of each proposal, in order.
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn saw(s: String) {
    SEEN.lock().unwrap().push(s);
}

/// A test plugin's observer: under a job it opens a catalog snapshot, reads one page, proposes deleting the event's
/// key against it, records what the host answered and acks whatever happened.
#[hook("object.committed")]
fn proposes(ev: &CommittedEvent) -> Result<(), Reason> {
    let Some(job) = ev.job() else {
        saw("no job".to_owned());
        return Ok(());
    };
    let snap = match job.catalog_open() {
        Ok(s) => s,
        Err(e) => {
            saw(format!("open:{}", e.code()));
            return Ok(());
        }
    };
    if let Err(e) = snap.scan(16) {
        saw(format!("scan:{}", e.code()));
        return Ok(());
    }
    saw(match snap.propose_delete(ev.key().as_bytes()) {
        Ok(Proposal::Applied) => "applied".to_owned(),
        Ok(Proposal::Absent) => "absent".to_owned(),
        Ok(Proposal::Refused(code)) => format!("refused:{code}"),
        Err(e) => format!("err:{}", e.code()),
    });
    Ok(())
}

// ---- the job's lease ----

const APPLY: u8 = 0;
const ABSENT: u8 = 1;
const REFUSE_HOLD: u8 = 2;
const DEFER: u8 = 3;

/// A held lease with a one-row catalog; each proposal is decided as `mode` says and its key recorded.
struct Lease {
    mode: AtomicU8,
    asked: Mutex<Vec<Vec<u8>>>,
}

impl JobLease for Lease {
    fn heartbeat(&self) -> Result<(), ExtError> {
        Ok(())
    }

    fn checkpoint(&self, _progress: &[u8]) -> Result<(), ExtError> {
        Ok(())
    }

    fn catalog_open(&self) -> Result<Duration, ExtError> {
        Ok(Duration::from_secs(60))
    }

    fn catalog_scan(
        &self,
        _after: Option<&[u8]>,
        _limit: u32,
        _max_bytes: usize,
    ) -> Result<CatalogPage, ExtError> {
        Ok(CatalogPage {
            rows: vec![CatalogRow {
                key: b"old/a".to_vec(),
                logical_length: 3,
                etag: b"e".to_vec(),
                last_modified_ns: 1,
                storage_class: 0,
            }],
            done: true,
            resume: None,
        })
    }

    fn propose_delete(&self, key: &[u8]) -> Result<ProposalAnswer, ExtError> {
        self.asked.lock().unwrap().push(key.to_vec());
        match self.mode.load(Ordering::SeqCst) {
            APPLY => Ok(ProposalAnswer::Applied),
            ABSENT => Ok(ProposalAnswer::Absent),
            REFUSE_HOLD => Ok(ProposalAnswer::Refused("LK_LEGAL_HOLD_ACTIVE")),
            _ => Err(ExtError::DependencyUnavailable),
        }
    }
}

fn caps(names: &[&str]) -> CapabilitySet {
    CapabilitySet::from_names(names.iter().map(|n| CapabilityName::new(n).unwrap()))
}

#[test]
fn s425_a_jobs_delete_proposal_reaches_the_host_only_with_its_capability() {
    let (b, w) = {
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        (UnixDatagram::from(a), UnixDatagram::from(b))
    };
    let worker = thread::spawn(move || session::run(w, &[proposes::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(caps(&["catalog.snapshot", "mutation.propose:delete"]));
    let lease = Lease {
        mode: AtomicU8::new(APPLY),
        asked: Mutex::new(Vec::new()),
    };
    let deadline = Duration::from_secs(5);
    let seen = || std::mem::take(&mut *SEEN.lock().unwrap());
    let asked = || std::mem::take(&mut *lease.asked.lock().unwrap());
    let mut id = 0u8;
    let mut job = |s: &mut BrokerSession<UnixDatagram>, key: &str| {
        id += 1;
        s.notify_job(hook(), ctx(id), committed(key), deadline, &lease)
    };

    // ALLOW: applied, absent and refused answers reach the worker; the delivery is the worker's own answer
    for (mode, want) in [
        (APPLY, "applied"),
        (ABSENT, "absent"),
        (REFUSE_HOLD, "refused:LK_LEGAL_HOLD_ACTIVE"),
    ] {
        lease.mode.store(mode, Ordering::SeqCst);
        assert_eq!(job(&mut s, "old/a"), Ok(()), "mode {mode}");
        assert_eq!(seen(), [want]);
        assert_eq!(asked(), [b"old/a".to_vec()], "the key the worker named");
    }

    // DENY: a deferred proposal answers the delivery undelivered though the worker acked it, so it is delivered again;
    // the redelivery, decided, is delivered
    lease.mode.store(DEFER, Ordering::SeqCst);
    assert_eq!(job(&mut s, "old/a"), Err(ExtError::DependencyUnavailable));
    assert_eq!(seen(), ["err:EXT_DEPENDENCY_UNAVAILABLE"]);
    lease.mode.store(APPLY, Ordering::SeqCst);
    assert_eq!(job(&mut s, "old/a"), Ok(()), "the redelivery");
    assert_eq!(seen(), ["applied"]);
    asked();

    // DENY: without mutation.propose:delete (another kind's capability only) the proposal is refused before the host is
    // asked; the delivery is the worker's own answer
    s.set_host_capabilities(caps(&["catalog.snapshot", "mutation.propose:tag"]));
    assert_eq!(job(&mut s, "old/a"), Ok(()));
    assert_eq!(seen(), ["err:EXT_CAPABILITY_DENIED"]);
    assert!(asked().is_empty(), "the host was never asked");

    // DENY: outside a job the worker holds no job handle to propose with
    s.set_host_capabilities(caps(&["catalog.snapshot", "mutation.propose:delete"]));
    assert_eq!(
        s.notify(hook(), ctx(200), committed("old/a"), deadline),
        Ok(())
    );
    assert_eq!(seen(), ["no job"]);
    assert!(asked().is_empty());

    assert!(!s.is_closed());
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}
