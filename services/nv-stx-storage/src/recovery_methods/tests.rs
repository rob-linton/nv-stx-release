//! S4.18 T2-1c-1: the 0x0219 dispatch before the writer. DENY: an unknown attempt, another attempt's sequence (another
//! attempt's prefix), a body over the bound and every other method; ALLOW: the open attempt's object reaches the writer
//! once and its receipt is the answer.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Mutex;

use super::*;
use nv_stx_backup::receipt::ReceiptMac;
use nv_stx_backup::recovery_family::{
    ABANDON_CHECKPOINT, FETCH_RECORDS, HOST_METHODS, OPEN_CHECKPOINT, PROPOSE_CHECKPOINT,
    READ_SNAPSHOT,
};
use nv_stx_backup::wire::PutRepositoryObjectRequest;
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{
    BackupAttemptId, BackupPolicyId, CheckpointId, ClusterId, NamespaceId, TenantId,
};
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::scope::NamespaceScope;

use crate::exec::repository_write::AttemptBinding;

const ATTEMPT: [u8; 16] = [0xBA; 16];

struct NoMac;
impl ReceiptMac for NoMac {
    fn mac(&self, _: &[u8]) -> [u8; 32] {
        [0x3A; 32]
    }
}

/// A writer that records each call and answers a fixed receipt.
#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<(u64, String)>>,
}

impl RepositoryPut for Fake {
    fn inline_max(&self) -> u64 {
        1 << 20
    }
    fn put(&self, binding: &AttemptBinding, input: &PutInput) -> Result<Receipt, ErrorCode> {
        self.calls
            .lock()
            .unwrap()
            .push((binding.seq, input.key.clone()));
        Ok(Receipt {
            key: input.key.clone(),
            size: u64::try_from(input.bytes.len()).unwrap(),
            sha256: input.sha256.to_vec(),
            binding_mac: vec![0x3A; 32],
            durability: 1,
            ..Receipt::default()
        })
    }
}

fn methods(seq: u64) -> StorageRecoveryMethods<Fake> {
    let attempts = Arc::new(OpenAttempts::default());
    attempts.insert(
        AttemptBinding::new(
            NamespaceScope {
                tenant: TenantId::from_bytes([1; 16]).unwrap(),
                namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
            },
            NamespaceEpoch::new(1).unwrap(),
            AuthorityScope::Cluster(ClusterId::from_bytes([0xC1; 16]).unwrap()),
            BackupPolicyId::from_bytes([0xB1; 16]).unwrap(),
            CheckpointId::from_bytes([0xC4; 16]).unwrap(),
            BackupAttemptId::from_bytes(ATTEMPT).unwrap(),
            seq,
            Arc::new(NoMac),
        )
        .unwrap(),
    );
    StorageRecoveryMethods {
        attempts,
        writer: Fake::default(),
    }
}

fn body(attempt: [u8; 16], key: &str, bytes: &[u8]) -> Vec<u8> {
    PutRepositoryObjectRequest {
        attempt: attempt.to_vec(),
        key: key.into(),
        bytes: bytes.to_vec(),
        sha256: aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
            .as_ref()
            .to_vec(),
    }
    .encode_to_vec()
}

#[test]
fn the_open_attempts_object_reaches_the_writer_and_its_receipt_is_the_answer() {
    let m = methods(2);
    let key = "snap/0000000000000002/p0000.sp";
    let out = m
        .handle(PUT_REPOSITORY_OBJECT, &body(ATTEMPT, key, b"part"))
        .unwrap();
    let r = Receipt::decode(&*out).unwrap();
    assert_eq!(r.key, key);
    assert_eq!(r.size, 4);
    assert_eq!(*m.writer.calls.lock().unwrap(), vec![(2, key.to_owned())]);
}

#[test]
fn an_unknown_attempt_or_another_attempts_prefix_is_concealed_and_writes_nothing() {
    let m = methods(2);
    for (attempt, key) in [
        ([0xBB; 16], "snap/0000000000000002/p0000.sp"),
        // another checkpoint's sequence: another attempt's prefix
        (ATTEMPT, "snap/0000000000000003/p0000.sp"),
        (ATTEMPT, "ckpt/0000000000000001.mf"),
    ] {
        assert_eq!(
            m.handle(PUT_REPOSITORY_OBJECT, &body(attempt, key, b"part")),
            Err(err::ERR_CONCEALED_NOT_FOUND),
            "{key}"
        );
    }
    // a forgotten attempt is unknown from then on
    m.attempts
        .remove(&BackupAttemptId::from_bytes(ATTEMPT).unwrap());
    assert_eq!(
        m.handle(
            PUT_REPOSITORY_OBJECT,
            &body(ATTEMPT, "snap/0000000000000002/p0000.sp", b"part")
        ),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert!(m.writer.calls.lock().unwrap().is_empty());
}

#[test]
fn a_refused_request_never_reaches_the_writer() {
    let m = methods(2);
    let key = "snap/0000000000000002/p0000.sp";
    let over = vec![0u8; 960 * 1024 + 1];
    assert_eq!(
        m.handle(PUT_REPOSITORY_OBJECT, &body(ATTEMPT, key, &over)),
        Err(err::ERR_LIMIT_EXCEEDED)
    );
    assert_eq!(
        m.handle(
            PUT_REPOSITORY_OBJECT,
            &body(ATTEMPT, "rec/0000000000000002/r.rc", b"r")
        ),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    let mut bad = PutRepositoryObjectRequest::decode(&*body(ATTEMPT, key, b"p")).unwrap();
    bad.sha256 = vec![0u8; 32];
    assert_eq!(
        m.handle(PUT_REPOSITORY_OBJECT, &bad.encode_to_vec()),
        Err(nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY)
    );
    assert!(m.writer.calls.lock().unwrap().is_empty());
}

#[test]
fn every_other_declared_method_is_planned() {
    let m = methods(2);
    for method in HOST_METHODS
        .iter()
        .copied()
        .filter(|x| *x != PUT_REPOSITORY_OBJECT)
    {
        assert_eq!(
            m.handle(method, &[]),
            Err(err::ERR_FEATURE_PLANNED),
            "{method:#06x}"
        );
    }
    for method in [
        OPEN_CHECKPOINT,
        READ_SNAPSHOT,
        FETCH_RECORDS,
        PROPOSE_CHECKPOINT,
        ABANDON_CHECKPOINT,
    ] {
        assert!(HOST_METHODS.contains(&method));
    }
    assert!(m.writer.calls.lock().unwrap().is_empty());
}
