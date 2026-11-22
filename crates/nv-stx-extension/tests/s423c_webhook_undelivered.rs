//! S4.23 piece C: an `object.committed` delivery whose webhook was not delivered is answered undelivered, through the
//! real broker `BrokerSession` and a real SDK worker over a `SOCK_SEQPACKET` pair. The broker egress is a double that
//! answers the status its destination names; the worker's own view of each call is its oracle beside the session's.
//!
//! ALLOW: an observer whose webhook got a 2xx (or that sent none) is delivered (`Ok`); its own error after a 2xx stays
//! its own error (`EXT_HOOK_ERROR`, consumed by the host). DENY: a non-2xx answer, no answer or the broker's refusal
//! makes `notify` and `notify_job` answer `EXT_DEPENDENCY_UNAVAILABLE` whatever the observer answered, so the host's
//! job retries the event; the mark lasts one invocation only, and the session stays open throughout.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::net::UnixDatagram;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use nv_stx_extension::broker::egress::Egress;
use nv_stx_extension::broker::job::JobLease;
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
        entry: "webhook-undelivered-test".to_owned(),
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
        // the fields S3.9 adds (output_grant, the version fields): this observer reads none of them
        ..Default::default()
    }
}

// ---- the real SDK worker ----

/// What each of the worker's webhook calls answered it, in order.
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// A test plugin's observer, written against the public SDK prelude only: the key names the destination it sends one
/// webhook to (`none`: it sends none); a `+err` suffix makes it answer its own error afterwards.
#[hook("object.committed")]
fn sends(ev: &CommittedEvent) -> Result<(), Reason> {
    let (dest, own_error) = match ev.key().strip_suffix("+err") {
        Some(d) => (d, true),
        None => (ev.key(), false),
    };
    if dest != "none" {
        let r = ev.webhook(dest, "ev-1", b"{}");
        SEEN.lock().unwrap().push(match r {
            Ok(status) => status.to_string(),
            Err(e) => e.code().to_owned(),
        });
    }
    if own_error {
        Err(Reason::new("the observer's own error"))
    } else {
        Ok(())
    }
}

/// The broker egress double: `sNNN` answers status NNN, `theirs` is refused (`EXT_CAPABILITY_DENIED`, a destination
/// the binding may not use), and anything else gets no answer (`EXT_DEPENDENCY_UNAVAILABLE`, a silent destination).
struct Statuses;

impl Egress for Statuses {
    fn request(
        &self,
        _profile: &str,
        destination: &str,
        _delivery_id: &str,
        _body: &[u8],
        _deadline: Instant,
    ) -> Result<u16, ExtError> {
        if destination == "theirs" {
            return Err(ExtError::CapabilityDenied);
        }
        destination
            .strip_prefix('s')
            .and_then(|s| s.parse().ok())
            .ok_or(ExtError::DependencyUnavailable)
    }
}

/// A lease the coordinator holds.
struct Held;

impl JobLease for Held {
    fn heartbeat(&self) -> Result<(), ExtError> {
        Ok(())
    }

    fn checkpoint(&self, _progress: &[u8]) -> Result<(), ExtError> {
        Ok(())
    }
}

/// One session and the worker's statics, so the cases run in one test.
#[test]
fn s423c_an_undelivered_webhook_answers_the_delivery_undelivered() {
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
    let worker = thread::spawn(move || session::run(w, &[sends::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(CapabilitySet::from_names([CapabilityName::new(
        "egress:https-webhook-v1",
    )
    .unwrap()]));
    s.set_egress(Box::new(Statuses));
    let deadline = Duration::from_secs(5);
    let seen = || std::mem::take(&mut *SEEN.lock().unwrap());
    let mut id = 0u8;
    let mut notify = |s: &mut BrokerSession<UnixDatagram>, key: &str| {
        id += 1;
        s.notify(hook(), ctx(id), committed(key), deadline)
    };

    // ALLOW: a 2xx is a delivery, and so is an observer that sends nothing
    for (key, status) in [("s200", "200"), ("s204", "204"), ("s299", "299")] {
        assert_eq!(notify(&mut s, key), Ok(()), "{key}");
        assert_eq!(seen(), [status]);
    }
    assert_eq!(notify(&mut s, "none"), Ok(()));
    assert!(seen().is_empty());

    // DENY: a non-2xx answer, no answer, or the broker's refusal: undelivered, whatever the observer answered
    for (key, worker_saw) in [
        ("s302", "302"),
        ("s404", "404"),
        ("s500", "500"),
        ("silent", "EXT_DEPENDENCY_UNAVAILABLE"),
        ("theirs", "EXT_CAPABILITY_DENIED"),
        ("s503+err", "503"),
    ] {
        assert_eq!(
            notify(&mut s, key),
            Err(ExtError::DependencyUnavailable),
            "{key}"
        );
        assert_eq!(seen(), [worker_saw], "{key}");
    }

    // ALLOW: the observer's own error after a delivered webhook stays its own error (consumed by the host)
    assert_eq!(notify(&mut s, "s204+err"), Err(ExtError::HookError));
    assert_eq!(seen(), ["204"]);

    // the mark lasts one invocation: the next delivered webhook is delivered again
    assert_eq!(notify(&mut s, "s500"), Err(ExtError::DependencyUnavailable));
    assert_eq!(notify(&mut s, "s201"), Ok(()));
    assert_eq!(seen(), ["500", "201"]);

    // as a job (`notify_job`): the same rule
    assert_eq!(
        s.notify_job(hook(), ctx(100), committed("s503"), deadline, &Held),
        Err(ExtError::DependencyUnavailable)
    );
    assert_eq!(
        s.notify_job(hook(), ctx(101), committed("s200"), deadline, &Held),
        Ok(())
    );
    assert_eq!(seen(), ["503", "200"]);

    // the session stays open through every undelivered webhook: the worker is not at fault
    assert!(!s.is_closed());
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}
