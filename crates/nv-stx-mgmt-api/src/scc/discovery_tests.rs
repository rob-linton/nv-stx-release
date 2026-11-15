#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::collections::VecDeque;

use nv_stx_config::instance_token::InstanceToken;

use super::*;
use crate::scc::{
    HelloAck, ProductDispatchError, Role, ScBody, SccRefusal, SccSession, SccTransport,
    decode_packet, encode_packet,
};

fn entry(mount: &str) -> StorageDiscoveryEntry {
    StorageDiscoveryEntry {
        mount_ref: mount.to_owned(),
        fs_uuid: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".to_owned(),
        fs_uuid_source: "udev".to_owned(),
        device_id_kind: "nguid".to_owned(),
        device_id: "00112233445566778899aabbccddeeff".to_owned(),
        device_serial: "S6XNNS0T123456".to_owned(),
        attachment: "host-exported".to_owned(),
        transport: "rdma".to_owned(),
        size_bytes: 1_000_204_886_016,
        free_bytes: 999_000_000_000,
        media_class: "nvme".to_owned(),
        descriptor: "ours".to_owned(),
        occupied: false,
        qualification: "development-only".to_owned(),
        excluded: String::new(),
    }
}

fn report(n: usize) -> StorageDiscoveryReport {
    StorageDiscoveryReport {
        discoveries: (0..n).map(|i| entry(&format!("/mnt/p{i:03}"))).collect(),
        truncated: false,
        observed_unix_ms: 1_800_000_000_123,
        request_id: 9,
        error: String::new(),
    }
}

/// ALLOW: a query and a two-entry report round-trip through one SCC packet each, field for field.
#[test]
fn the_query_and_report_round_trip() {
    let q = ScBody::StorageDiscoveryQuery(StorageDiscoveryQuery { request_id: 9 });
    assert_eq!(
        decode_packet(&encode_packet(q.clone()).unwrap()).unwrap(),
        q
    );
    let r = ScBody::StorageDiscoveryReport(report(2));
    let back = decode_packet(&encode_packet(r.clone()).unwrap()).unwrap();
    assert_eq!(back, r);
    let ScBody::StorageDiscoveryReport(back) = back else {
        panic!("not a report")
    };
    assert_eq!(check_report(&back), Ok(()));
    let err = StorageDiscoveryReport {
        request_id: 9,
        error: "ERR_DEPENDENCY_UNAVAILABLE".to_owned(),
        ..StorageDiscoveryReport::default()
    };
    assert_eq!(check_report(&err), Ok(()));
}

/// DENY: 65 entries, an over-long or control-holding string, a malformed error and an error with records are each
/// refused whole; 64 entries and a 256-byte string pass.
#[test]
fn a_report_breaking_a_field_rule_is_refused_whole() {
    assert_eq!(check_report(&report(MAX_DISCOVERIES)), Ok(()));
    assert_eq!(
        check_report(&report(MAX_DISCOVERIES + 1)),
        Err(ReportRefusal::TooManyEntries { got: 65 })
    );
    let mut r = report(2);
    r.discoveries[1].device_serial = "s".repeat(MAX_FIELD_BYTES);
    assert_eq!(check_report(&r), Ok(()));
    r.discoveries[1].device_serial.push('s');
    assert_eq!(
        check_report(&r),
        Err(ReportRefusal::FieldMalformed {
            entry: 1,
            field: "device_serial"
        })
    );
    let mut r = report(1);
    r.discoveries[0].mount_ref = "/mnt/a\nNODE x".to_owned();
    assert_eq!(
        check_report(&r),
        Err(ReportRefusal::FieldMalformed {
            entry: 0,
            field: "mount_ref"
        })
    );
    for bad in ["err_lower", "ERR SPACE", &"E".repeat(MAX_ERROR_BYTES + 1)] {
        let r = StorageDiscoveryReport {
            error: bad.to_owned(),
            ..StorageDiscoveryReport::default()
        };
        assert_eq!(
            check_report(&r),
            Err(ReportRefusal::ErrorMalformed),
            "{bad}"
        );
    }
    let r = StorageDiscoveryReport {
        error: "ERR_INTERNAL".to_owned(),
        ..report(1)
    };
    assert_eq!(check_report(&r), Err(ReportRefusal::ErrorWithRecords));
}

/// A storage role behind one session: answers `Hello` with `ack` and each query with `answer(query)`.
struct Storage {
    ack: HelloAck,
    answer: Box<dyn FnMut(u64) -> Option<ScBody>>,
    out: VecDeque<Vec<u8>>,
    queries: usize,
}

impl SccTransport for Storage {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        match decode_packet(packet).unwrap() {
            ScBody::Hello(_) => self
                .out
                .push_back(encode_packet(ScBody::HelloAck(self.ack.clone())).unwrap()),
            ScBody::StorageDiscoveryQuery(q) => {
                self.queries += 1;
                if let Some(b) = (self.answer)(q.request_id) {
                    self.out.push_back(encode_packet(b).unwrap());
                }
            }
            other => panic!("unexpected {other:?}"),
        }
        Ok(())
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.out.pop_front())
    }
}

fn storage(role: Role, answer: impl FnMut(u64) -> Option<ScBody> + 'static) -> Storage {
    Storage {
        ack: HelloAck {
            protocol_major: 1,
            protocol_minor: 0,
            role: role as i32,
            pid: 42,
            instance_token: vec![5; 32],
            loaded_artifact_digest: vec![1; 32],
            release_version: "1.0.0".to_owned(),
            capabilities: Vec::new(),
        },
        answer: Box::new(answer),
        out: VecDeque::new(),
        queries: 0,
    }
}

fn token() -> InstanceToken {
    InstanceToken::from_wire(&[5; 32]).unwrap()
}

/// ALLOW: the session sends one query and returns the paired report; the session stays usable.
#[test]
fn the_session_returns_the_paired_report() {
    let t = storage(Role::Storage, |id| {
        Some(ScBody::StorageDiscoveryReport(StorageDiscoveryReport {
            request_id: id,
            ..report(2)
        }))
    });
    let mut s = SccSession::open(t, &token(), Role::Storage).unwrap();
    let r = s.storage_discovery(9).unwrap();
    assert_eq!(r.discoveries.len(), 2);
    assert!(!s.broken());
    assert_eq!(s.storage_discovery(10).unwrap().request_id, 10);
}

/// DENY: another request's report, another message or no answer breaks the session (`Unavailable`); a malformed report
/// is `ReportRefused`; request ID 0 and a non-storage role send nothing.
#[test]
fn the_session_refuses_an_unpaired_or_malformed_answer() {
    let other = |_: u64| {
        Some(ScBody::StorageDiscoveryReport(StorageDiscoveryReport {
            request_id: 1,
            ..report(1)
        }))
    };
    let mut s = SccSession::open(storage(Role::Storage, other), &token(), Role::Storage).unwrap();
    assert_eq!(
        s.storage_discovery(9),
        Err(ProductDispatchError::Unavailable)
    );
    assert!(s.broken());
    assert_eq!(
        s.storage_discovery(9),
        Err(ProductDispatchError::Unavailable)
    );
    let mut s =
        SccSession::open(storage(Role::Storage, |_| None), &token(), Role::Storage).unwrap();
    assert_eq!(
        s.storage_discovery(9),
        Err(ProductDispatchError::Unavailable)
    );
    let big = |id: u64| {
        Some(ScBody::StorageDiscoveryReport(StorageDiscoveryReport {
            request_id: id,
            ..report(65)
        }))
    };
    let mut s = SccSession::open(storage(Role::Storage, big), &token(), Role::Storage).unwrap();
    assert_eq!(
        s.storage_discovery(9),
        Err(ProductDispatchError::ReportRefused(
            ReportRefusal::TooManyEntries { got: 65 }
        ))
    );
    assert!(!s.broken());
    let mut s =
        SccSession::open(storage(Role::Storage, |_| None), &token(), Role::Storage).unwrap();
    assert!(matches!(
        s.storage_discovery(0),
        Err(ProductDispatchError::Malformed(_))
    ));
    assert!(!s.broken());
    let mut s = SccSession::open(storage(Role::Kms, |_| None), &token(), Role::Kms).unwrap();
    assert_eq!(
        s.storage_discovery(9),
        Err(ProductDispatchError::NotOffered)
    );
    // a HelloAck of the wrong role never opens a storage session
    assert!(matches!(
        SccSession::open(storage(Role::Kms, |_| None), &token(), Role::Storage),
        Err(ProductDispatchError::Refused(SccRefusal::RoleMismatch))
    ));
}
