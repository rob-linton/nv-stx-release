//! S3.4 T7 follow-up M1: storage's plugin-work producer, from the bed's `[metering]` table to a sealed checkpoint, and
//! its boot epoch across starts.
// the bed's `[metering]` table exists only in dev-worker builds (the parent declares this module `#[cfg(test)]`, the
// form pools::tests' write-path scan accepts for a `tests.rs`)
#![cfg(feature = "dev-worker")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;
use std::time::Duration;

use nv_stx_billing::evidence::{Body, decode};
use nv_stx_billing::producer::{ProducerId, ProducerKind};
use nv_stx_extension::broker::job::JobLease;
use nv_stx_extension::supervisor::{
    BindingConfigOffer, InvocationCharge, LiveWorker, ObservedObject, SupervisedGate, WorkerKey,
    WorkerLauncher,
};
use nv_stx_extension_api::dispatch::MetadataView;
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_types::id::{BucketId, NamespaceId};
use serde_json::json;

use super::*;

const DEV: [u8; 32] = [0xD1; 32];
const BINDING: [u8; 16] = [0xB1; 16];
const NS: [u8; 16] = [0x4E; 16];
const DEADLINE: Duration = Duration::from_secs(2);

/// A fresh scratch directory of this test process.
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-storage-pmeter-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

fn assignment(index: u16) -> MeteringConfig {
    MeteringConfig {
        producer_id: ProducerId::from_bytes([0x3C; 16]).expect("producer id"),
        producer_index: index,
    }
}

/// A worker that answers every gate and acknowledges every event.
struct W;

impl LiveWorker for W {
    fn digest(&self) -> [u8; 32] {
        DEV
    }
    fn pid(&self) -> i32 {
        7
    }
    fn gate(
        &mut self,
        _: HookId,
        _: MetadataView<'_>,
        _: Duration,
    ) -> Result<GateOutcome, ExtError> {
        Ok(GateOutcome::Continue)
    }
    fn observe(
        &mut self,
        _: HookId,
        _: ObservedObject<'_>,
        _: Duration,
        _: Option<&dyn JobLease>,
    ) -> Result<(), ExtError> {
        Ok(())
    }
    fn kill(&mut self) {}
}

struct L;

impl WorkerLauncher for L {
    fn launch(
        &self,
        _: &WorkerKey,
        _: &BindingConfigOffer,
    ) -> Result<Box<dyn LiveWorker>, ExtError> {
        Ok(Box::new(W))
    }
}

/// SEAM-18 §3.18: each start of the producer takes the next `boot_seq` from its counter file under
/// `<runtime_dir>/producers/nvstx-storage/`, written durably before the producer counts. PRESERVE: two starts are 1
/// then 2, each the file's value. DENY: a garbage counter is never read as a value; the next start restarts at 1.
#[test]
fn s34t7_m1_the_boot_seq_increments_across_two_starts() {
    let runtime = scratch("boot");
    let dir = bed_state_dir(&runtime);
    assert_eq!(dir, runtime.join("producers").join("nvstx-storage"));
    let file = dir.join(BOOT_SEQ_FILE);
    let m = assignment(2);
    let epoch = |p: &PluginMeters| p.counters().producer().epoch;
    let first = open(m.producer_id, m.producer_index, &dir).expect("first start");
    assert_eq!(epoch(&first).boot_seq, 1);
    assert_eq!(std::fs::read_to_string(&file).expect("counter"), "1\n");
    drop(first);
    // the started form, with its period task: the second start
    let second = start(&m, &runtime).expect("second start");
    assert_eq!(epoch(&second).boot_seq, 2);
    assert_eq!(std::fs::read_to_string(&file).expect("counter"), "2\n");
    drain(&second);
    drop(second);
    assert!(
        !dir.join(BOOT_SEQ_TMP).exists(),
        "no temporary file is left"
    );
    // DENY: a counter that is not a number restarts the series at 1 (reset_seen), never a reused epoch
    std::fs::write(&file, b"not a number\n").expect("garbage");
    let (boot_seq, reset_seen) = next_boot(&dir).expect("next");
    assert_eq!((boot_seq, reset_seen), (1, true));
    let (boot_seq, reset_seen) = next_boot(&dir).expect("next");
    assert_eq!((boot_seq, reset_seen), (2, false));
    let _ = std::fs::remove_dir_all(&runtime);
}

/// WP-D2-04 task 7 through storage's own attach: a `[metering]` table builds the `ExtensionHost` producer of its
/// assignment, and the supervisor storage builds (`exec::put_admit::metered`, as `supervised` attaches it) counts a
/// hook call into a sealed checkpoint, which is released unappended (owner ruling B1). DENY: a call on the fixed
/// development key (no namespace, no charge) is not counted.
#[test]
fn s34t7_m1_a_metering_table_builds_the_producer_and_a_counted_hook_call_is_sealed() {
    let cfg = crate::config::tests::config_with("pmeter-m1", |v| {
        v["metering"] = json!({
            "producer_id": crate::config::tests::producer_text(),
            "producer_index": 7
        });
    })
    .expect("valid");
    let m = cfg.metering.expect("the bed's assignment");
    let runtime = scratch("count");
    let meters = start(&m, &runtime).expect("the producer starts");
    let producer = meters.counters().producer();
    assert_eq!(
        (
            producer.id,
            producer.kind,
            producer.index,
            producer.epoch.boot_seq
        ),
        (m.producer_id, ProducerKind::ExtensionHost, 7, 1)
    );
    let gate = crate::exec::put_admit::metered(
        SupervisedGate::new(
            L,
            WorkerKey {
                binding: crate::exec::put_admit::DEV_WORKER_BINDING,
                generation: 1,
                digest: DEV,
                namespace: None,
            },
        ),
        Some(meters.clone()),
    );
    let object = ObservedObject {
        bucket: b"b1",
        key: b"in/a",
        size: 1,
        content_type: b"",
        user_metadata: &[],
        version_seq: 1,
        version_kind: 1,
    };
    let hook = HookId::from_name("object.committed").expect("hook");
    // ALLOW: one delivery on the bucket's binding, charged to its bucket
    gate.observe_bound(
        &WorkerKey {
            binding: BINDING,
            generation: 3,
            digest: DEV,
            namespace: Some(NS),
        },
        &BindingConfigOffer::default(),
        &InvocationCharge {
            bucket: Some(BucketId::from_bytes([0xBB; 16]).expect("bucket")),
            principal: None,
        },
        hook,
        object,
        DEADLINE,
        None,
    )
    .expect("delivered");
    // DENY: the fixed development key has no namespace and the call no charge
    gate.observe(hook, object, DEADLINE, None)
        .expect("delivered");
    let sealed = meters.cut(false, true);
    assert_eq!(sealed.len(), 1, "one active namespace");
    assert_eq!(
        sealed[0].namespace,
        NamespaceId::from_bytes(NS).expect("ns")
    );
    let Some(Body::Counter(c)) = decode(&sealed[0].parts[0]).expect("decode").body else {
        panic!("not a counter checkpoint");
    };
    let got: Vec<(u32, u64)> = c
        .series
        .iter()
        .map(|d| (d.meter_ordinal, d.delta))
        .collect();
    assert_eq!(got, [(0x0030, 1)], "one plugin.invocations, nothing else");
    // B1: released unappended, so the next cut carries nothing over
    assert!(meters.cut(false, true).is_empty());
    assert_eq!(
        std::fs::read_to_string(bed_state_dir(&runtime).join(BOOT_SEQ_FILE)).expect("counter"),
        "1\n"
    );
    drop(gate);
    drain(&meters);
    let _ = std::fs::remove_dir_all(&runtime);
}
