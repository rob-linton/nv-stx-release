//! S4.23 slice 1c: the product port over the binding resolver, its real release-tree reader and the resolver's test
//! slots (the in-process worker is the only stand-in, `crate::exec::resolver::tests`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11

use super::*;
use crate::exec::resolver::tests::{Answer, bound, resolver};
use crate::releases::tests::{Plugin, WORKER, scratch};
use nv_stx_types::id::BucketId;

const EV_NS: [u8; 16] = [0x5E; 16];

fn event(binding: Option<Bound>, md: &[(&[u8], &[u8])]) -> CommittedEvent {
    CommittedEvent {
        operation_id: u128::from_be_bytes([0x21; 16]),
        bucket: b"b1".to_vec(),
        key: b"k1".to_vec(),
        size: 3,
        content_type: b"text/csv".to_vec(),
        user_metadata: md.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect(),
        generation: [0x31; 16],
        bucket_id: BucketId::from_bytes([0x33; 16]).unwrap(),
        binding: binding.map(Arc::new),
        namespace: EV_NS,
        invoker: None,
        version_seq: 0,
        version_kind: 0,
    }
}

const DS: &[(&[u8], &[u8])] = &[(b"dataset-id", b"ds-1")];

/// ALLOW: the event is delivered to the worker of its own binding: the release that
/// binding pins, launched once with the binding's key (generation, release, and the event's namespace) and settings;
/// the worker's answer decides (an ack is delivered, its denial is refused for good).
#[test]
fn s423_an_event_is_delivered_to_the_worker_of_its_own_binding() {
    let root = scratch("rdeliver-allow");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let port = ResolverDeliver::new(Arc::new(r)).unwrap();
    let b = bound(1, 4, release, Some(br#"{"mode":"enforce"}"#));

    let ev = event(Some(b.clone()), DS);
    assert_eq!(port.package_of(&ev), Some(release));
    assert!(port.resolves() && port.takes_job());
    assert_eq!(port.deliver(&ev), (Delivery::Delivered, super::super::ACK));
    // the worker's own denial is a refusal for good (dead-lettered, the PUT stands)
    let (d, _) = port.deliver(&event(Some(b), &[]));
    assert_eq!(d, Delivery::Refused);

    let l = launches.lock().unwrap();
    assert_eq!(l.len(), 1, "one worker per binding key, launched once");
    let (_, key, settings) = &l[0];
    assert_eq!(key.binding, [1; 16]);
    assert_eq!(key.generation, 4);
    assert_eq!(key.digest, release);
    // keyed to the namespace whose outbox the event came from, never the read scope's default
    assert_eq!(key.namespace, Some(EV_NS));
    assert_eq!(settings.as_slice(), br#"{"mode":"enforce"}"#);
}

/// DENY: an event without its binding, or whose binding pins a release not on this node, is never delivered to any
/// worker: nothing is launched and the event is held for a later delivery (the PUT stands, INV-EXT-39).
#[test]
fn s423_an_event_without_its_binding_or_release_reaches_no_worker() {
    let root = scratch("rdeliver-deny");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let port = ResolverDeliver::new(Arc::new(r)).unwrap();

    let ev = event(None, DS);
    assert_eq!(port.package_of(&ev), None);
    assert_eq!(port.deliver(&ev).0, Delivery::Retry);

    let mut missing = release;
    missing[0] ^= 0xFF;
    let (d, _) = port.deliver(&event(Some(bound(2, 1, missing, None)), DS));
    assert_eq!(d, Delivery::Retry);

    assert!(
        launches.lock().unwrap().is_empty(),
        "nothing was launched for an unbound or missing release"
    );
}

/// (S4.23 t5 slice 2) The feed's lease as a job's port reads it: steps succeed, and the one DestinationGrant record it
/// holds is answered for its own ID only.
struct GrantLease {
    row: nv_stx_metadata::records::destination_grant::DestinationGrant,
    reads: std::sync::atomic::AtomicU64,
}

impl JobLease for GrantLease {
    fn heartbeat(&self) -> Result<(), nv_stx_extension_api::errors::ExtError> {
        Ok(())
    }
    fn checkpoint(&self, _: &[u8]) -> Result<(), nv_stx_extension_api::errors::ExtError> {
        Ok(())
    }
}

impl FeedLease for GrantLease {
    fn destination_grant(
        &self,
        grant: nv_stx_types::id::DestinationGrantId,
    ) -> Result<
        Option<nv_stx_metadata::records::destination_grant::DestinationGrant>,
        nv_stx_extension_api::errors::ExtError,
    > {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok((grant.as_bytes().as_slice() == self.row.grant_id.as_slice()).then(|| self.row.clone()))
    }
    // harness: the coordinator's record serves this lease (S3.9's fence is tested on the worker port's own double)
    fn fence(&self) -> Result<(), nv_stx_extension_api::errors::ExtError> {
        Ok(())
    }
}

const GRANT: [u8; 16] = [0xD8; 16];

fn grant_now() -> u64 {
    5_000
}

/// A live grant `GRANT` for `derived.create` into `bucket` under `release`.
fn grant_row(bucket: [u8; 16], release: [u8; 32]) -> GrantLease {
    use nv_stx_metadata::records::destination_grant::{
        ACTION_DERIVED_CREATE, DestinationGrant, GrantState,
    };
    GrantLease {
        row: DestinationGrant {
            grant_id: GRANT.to_vec(),
            bucket: bucket.to_vec(),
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
        reads: std::sync::atomic::AtomicU64::new(0),
    }
}

/// S4.23 t5 slice 2 (S3.5 part (c), S3.2 output methods), through the product port and its resolved worker.
/// ALLOW: a binding whose field 17 names grant G, live for the event's bucket and the binding's release: its worker sees
/// G, opens and stages one output, and the acknowledged job answers it (the feed publishes it through its sink), the
/// grant read at begin and again at finish.
/// DENY: the binding names no output: its worker sees no grant, nothing is opened or answered and no grant is read; it
/// names G but G is for another bucket: nothing is staged or answered; a port without output terms answers nothing.
#[test]
fn s423s2_a_bound_job_stages_its_output_under_its_own_bindings_grant_only() {
    let root = scratch("rdeliver-output");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 2, Answer::Output);
    let port = ResolverDeliver::new(Arc::new(r))
        .unwrap()
        .with_output(128 * 1024, grant_now);
    let bucket = [0x33; 16];
    let with_output = |output: Option<[u8; 16]>| Bound {
        output: output.map(|g| nv_stx_types::id::DestinationGrantId::from_bytes(g).unwrap()),
        ..bound(1, 4, release, None)
    };

    // ALLOW
    let lease = grant_row(bucket, release);
    let (d, _, out) = port.deliver_job(&event(Some(with_output(Some(GRANT))), &[]), &lease);
    assert_eq!(d, Delivery::Delivered);
    assert_eq!(
        out.map(|o| o.body),
        Some(b"hi".to_vec()),
        "the staged output is answered"
    );
    assert_eq!(
        lease.reads.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "read at begin and finish"
    );

    // DENY: no output named
    let lease = grant_row(bucket, release);
    let (d, _, out) = port.deliver_job(&event(Some(with_output(None)), &[]), &lease);
    assert_eq!(d, Delivery::Delivered);
    assert!(out.is_none(), "no field 17: no output");
    assert_eq!(lease.reads.load(std::sync::atomic::Ordering::SeqCst), 0);

    // DENY: the binding's grant is another bucket's
    let lease = grant_row([0x44; 16], release);
    let (_, _, out) = port.deliver_job(&event(Some(with_output(Some(GRANT))), &[]), &lease);
    assert!(
        out.is_none(),
        "a grant that does not cover the output stages nothing"
    );

    // DENY: a port built without output terms
    let (r, _) = resolver(&root, 2, Answer::Output);
    let bare = ResolverDeliver::new(Arc::new(r)).unwrap();
    let lease = grant_row(bucket, release);
    let (_, _, out) = bare.deliver_job(&event(Some(with_output(Some(GRANT))), &[]), &lease);
    assert!(out.is_none());
    assert_eq!(lease.reads.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// CT-AUZ-34 (operator Q11), the worker's output port. ALLOW: the binding's field 17 names grant G of a SECOND bucket
/// of the namespace that names this binding: the worker opens and stages its output, the grant read at begin and
/// finish (the sink then publishes it into that bucket, rechecking G locked). DENY: G names another binding, and G is
/// revoked: nothing is staged or answered.
#[test]
fn ct_auz_34_a_second_buckets_grant_stages_only_for_the_binding_it_names() {
    let root = scratch("rdeliver-second-bucket");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 2, Answer::Output);
    let port = ResolverDeliver::new(Arc::new(r))
        .unwrap()
        .with_output(128 * 1024, grant_now);
    // the event's source bucket is 0x33; the grant is the second bucket 0x44's
    let second = [0x44; 16];
    let with_output = Bound {
        output: Some(nv_stx_types::id::DestinationGrantId::from_bytes(GRANT).unwrap()),
        ..bound(1, 4, release, None)
    };
    // claimed by `binding` at bind, (S3.9 1b) issued for outputs read from the event's bucket 0x33, to a grantee
    let named = |binding: [u8; 16]| {
        let mut lease = grant_row(second, release);
        lease.row.binding_id = binding.to_vec();
        lease.row.binding_generation = 1;
        lease.row.source_bucket = vec![0x33; 16];
        lease.row.grantee = vec![0x50; 16];
        lease
    };

    // ALLOW: names this binding ([1; 16], `bound`'s)
    let lease = named([1; 16]);
    let (d, _, out) = port.deliver_job(&event(Some(with_output.clone()), &[]), &lease);
    assert_eq!(d, Delivery::Delivered);
    assert_eq!(out.map(|o| o.body), Some(b"hi".to_vec()), "ALLOW");
    assert_eq!(
        lease.reads.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "read at begin and finish"
    );

    // DENY: names another binding
    let lease = named([2; 16]);
    let (_, _, out) = port.deliver_job(&event(Some(with_output.clone()), &[]), &lease);
    assert!(out.is_none(), "another binding's grant stages nothing");

    // DENY (S3.9 1a on 1b): the grant names another source bucket, or none
    for source in [vec![0x34; 16], Vec::new()] {
        let mut lease = named([1; 16]);
        lease.row.source_bucket = source;
        let (_, _, out) = port.deliver_job(&event(Some(with_output.clone()), &[]), &lease);
        assert!(
            out.is_none(),
            "a grant not naming the event's bucket as its source stages nothing"
        );
    }

    // DENY: revoked
    let mut lease = named([1; 16]);
    lease.row.state =
        u32::from(nv_stx_metadata::records::destination_grant::GrantState::Revoked.code());
    lease.row.revoked_ms = 2_000;
    let (_, _, out) = port.deliver_job(&event(Some(with_output), &[]), &lease);
    assert!(out.is_none(), "a revoked grant stages nothing");
}

/// S3.9 P3 (CT-ERR-29, the cp008-worker-killed scenario's product half), through the product port and the binding
/// resolver's supervisor (a /v1 binding's job worker): `ext.worker.kill` armed in the process's SCC registry for the
/// event's namespace, bucket and key prefix with `max_hits` 1.
/// ALLOW: the job's first attempt is killed mid-call (`EXT_WORKER_CRASHED`), held for a retry with no output answered;
/// the retry, after the supervisor's restart backoff, runs on a fresh worker and answers exactly one output.
/// DENY: the next matching job (key `k2`) is not killed: the arm ended at its count. PRESERVE: an arm for another
/// bucket in the same namespace never touches this binding's jobs.
/// Port level: the feed's lease expiry and takeover around the retry are the committed feed's own tests.
#[cfg(feature = "dev-failpoints")]
#[test]
fn s39_a_bound_job_killed_once_is_retried_and_answers_exactly_one_output() {
    use crate::exec::failpoint::DevFaults;
    use nv_stx_mgmt_api::scc::{FaultArm, FaultSelector, FaultState, fault_id};
    use std::time::Instant;

    let root = scratch("rdeliver-kill-once");
    let release = Plugin::new(WORKER).install(&root);
    let dev = Arc::new(DevFaults::default());
    let (r, launches) = resolver(&root, 2, Answer::Output);
    let port = ResolverDeliver::new(Arc::new(r.with_dev_faults(Arc::clone(&dev))))
        .unwrap()
        .with_output(128 * 1024, grant_now);
    let bucket = [0x33; 16];
    let arm = |seq: u32, bucket: [u8; 16], max_hits: u64| FaultArm {
        id: fault_id([0x5A; 16], seq).to_vec(),
        failpoint: "ext.worker.kill".to_owned(),
        selector: Some(FaultSelector {
            namespace_id: EV_NS.to_vec(),
            bucket_id: bucket.to_vec(),
            key_prefix: b"k".to_vec(),
        }),
        max_hits,
        expires_ms: 60_000,
        request_id: vec![0x61; 16],
    };
    for a in [arm(1, [0x44; 16], 1_000), arm(2, bucket, 1)] {
        assert_eq!(dev.arm(&a, Instant::now()).state, FaultState::Armed as i32);
    }
    let b = Bound {
        output: Some(nv_stx_types::id::DestinationGrantId::from_bytes(GRANT).unwrap()),
        ..bound(1, 4, release, None)
    };
    let ev = event(Some(b), &[]);

    // attempt 1: killed mid-call
    let (d, code, out) = port.deliver_job(&ev, &grant_row(bucket, release));
    assert_eq!((d, code), (Delivery::Retry, "EXT_WORKER_CRASHED"));
    assert!(out.is_none(), "a killed attempt answers no output");

    // the retry, once the restart backoff has passed: a fresh worker, exactly one output
    std::thread::sleep(nv_stx_extension::supervisor::RESTART_BACKOFF_MIN * 3);
    let (d, _, out) = port.deliver_job(&ev, &grant_row(bucket, release));
    assert_eq!(d, Delivery::Delivered);
    assert_eq!(out.map(|o| o.body), Some(b"hi".to_vec()));

    // DENY: the next matching job is not killed
    let mut ev2 = ev.clone();
    ev2.key = b"k2".to_vec();
    let (d, _, _) = port.deliver_job(&ev2, &grant_row(bucket, release));
    assert_eq!(d, Delivery::Delivered, "the spent arm killed again");
    assert_eq!(
        launches.lock().unwrap().len(),
        2,
        "one launch, one replacement after the kill"
    );
}
