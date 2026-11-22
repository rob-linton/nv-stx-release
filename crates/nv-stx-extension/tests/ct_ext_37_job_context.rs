//! S3.4 (WP-D2-04 slice 1) the job context of an `object.committed` delivery: host methods 0x0009 `heartbeat` and
//! 0x0008 `checkpoint` (SEAM-16 §3.12.4 "job context", §3.18) through the real broker `BrokerSession` and a real SDK
//! worker over a `SOCK_SEQPACKET` pair. CT-EXT-37's handle rule for the Job handle.
//!
//! ALLOW: an event delivered as a job (`notify_job`) gives the worker a `JobHandle`; its heartbeat and checkpoint reach
//! the host's `JobLease`. A lease the host's coordinator no longer holds answers the worker `EXT_LEASE_FENCED`, and the
//! delivery itself still ends with the worker's own answer.
//! DENY: an event delivered without a lease gives no handle; a Job handle the worker kept from an earlier invocation is
//! `EXT_HANDLE_INVALID` and the later invocation's lease is never asked.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::net::UnixDatagram;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use nv_stx_extension::broker::job::JobLease;
use nv_stx_extension::rpc::hello::BrokerOffer;
use nv_stx_extension::rpc::proto as bp;
use nv_stx_extension::rpc::session::{BrokerSession, HELLO_DEADLINE};
use nv_stx_extension::sandbox::peer::ExpectedPeer;
use nv_stx_extension_api::capability::CapabilitySet;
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
        entry: "job-context-test".to_owned(),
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
        content_type: "text/csv".to_owned(),
        user_metadata: BTreeMap::new(),
        source_handle: Vec::new(),
        job_handle: Vec::new(),
        output_grant: Vec::new(),
        version_seq: 0,
        version_kind: 0,
    }
}

// ---- the real SDK worker ----

/// What the worker's job calls answered, in order (the worker runs on a thread of this process).
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// A Job handle the worker keeps past its invocation (the stale-handle case).
static KEPT: Mutex<Option<JobHandle>> = Mutex::new(None);

fn shown(r: Result<(), HostError>) -> String {
    match r {
        Ok(()) => "ok".to_owned(),
        Err(e) => e.code().to_owned(),
    }
}

/// A test plugin's observer, written against the public SDK prelude only: on key `work` it heartbeats and checkpoints
/// through its own job; on `keep` it keeps its Job handle; on `stale` it heartbeats with the kept one.
#[hook("object.committed")]
fn worked(ev: &CommittedEvent) -> Result<(), Reason> {
    let mut seen = SEEN.lock().unwrap();
    match (ev.key(), ev.job()) {
        ("work", Some(j)) => {
            seen.push(shown(j.heartbeat()));
            seen.push(shown(j.checkpoint(b"half")));
        }
        ("keep", Some(j)) => {
            *KEPT.lock().unwrap() = Some(j.clone());
            seen.push("kept".to_owned());
        }
        ("stale", Some(_)) => match KEPT.lock().unwrap().as_ref() {
            Some(old) => seen.push(shown(old.heartbeat())),
            None => seen.push("nothing kept".to_owned()),
        },
        (_, None) => seen.push("no job".to_owned()),
        (_, Some(_)) => seen.push("unexpected key".to_owned()),
    }
    Ok(())
}

/// A host lease that records what it was asked, and answers as the coordinator would.
#[derive(Default)]
struct Recording {
    calls: Mutex<Vec<String>>,
    fenced: bool,
}

impl JobLease for Recording {
    fn heartbeat(&self) -> Result<(), ExtError> {
        self.calls.lock().unwrap().push("heartbeat".to_owned());
        if self.fenced {
            Err(ExtError::LeaseFenced)
        } else {
            Ok(())
        }
    }

    fn checkpoint(&self, progress: &[u8]) -> Result<(), ExtError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("checkpoint {}", String::from_utf8_lossy(progress)));
        if self.fenced {
            Err(ExtError::LeaseFenced)
        } else {
            Ok(())
        }
    }
}

/// One session, the worker's answers and the leases' calls: the tests share the statics, so they run in one test.
#[test]
fn s34_job_context_reaches_the_lease_only_through_the_invocations_own_handle() {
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
    let worker = thread::spawn(move || session::run(w, &[worked::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    // no capability is needed for the job context: the delivery's lease is what allows it
    s.set_host_capabilities(CapabilitySet::from_names([]));
    let deadline = Duration::from_secs(5);
    let seen = || std::mem::take(&mut *SEEN.lock().unwrap());

    // ALLOW: a job delivery's heartbeat and checkpoint reach its lease
    let lease = Recording::default();
    s.notify_job(hook(), ctx(1), committed("work"), deadline, &lease)
        .unwrap();
    assert_eq!(seen(), ["ok", "ok"]);
    assert_eq!(
        *lease.calls.lock().unwrap(),
        ["heartbeat", "checkpoint half"]
    );

    // a lease the coordinator no longer holds: the worker sees EXT_LEASE_FENCED; the delivery is the worker's answer
    let fenced = Recording {
        fenced: true,
        ..Recording::default()
    };
    s.notify_job(hook(), ctx(2), committed("work"), deadline, &fenced)
        .unwrap();
    assert_eq!(seen(), ["EXT_LEASE_FENCED", "EXT_LEASE_FENCED"]);
    assert_eq!(fenced.calls.lock().unwrap().len(), 2);

    // DENY: an event delivered without a lease carries no Job handle, even when the caller's input names one
    let mut forged = committed("work");
    forged.job_handle = vec![3; 17];
    s.notify(hook(), ctx(3), forged, deadline).unwrap();
    assert_eq!(seen(), ["no job"]);

    // DENY: a Job handle kept from an earlier invocation is refused in a later one, whose lease is never asked
    let first = Recording::default();
    s.notify_job(hook(), ctx(4), committed("keep"), deadline, &first)
        .unwrap();
    assert_eq!(seen(), ["kept"]);
    let later = Recording::default();
    s.notify_job(hook(), ctx(5), committed("stale"), deadline, &later)
        .unwrap();
    assert_eq!(seen(), ["EXT_HANDLE_INVALID"]);
    assert!(first.calls.lock().unwrap().is_empty());
    assert!(later.calls.lock().unwrap().is_empty());

    // the session stays open through every refusal
    assert!(!s.is_closed());
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}
