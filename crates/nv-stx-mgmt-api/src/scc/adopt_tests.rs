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
    HelloAck, ProductDispatchError, Role, ScBody, SccSession, SccTransport, decode_packet,
    encode_packet,
};

const UUID: [u8; 16] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
];
const POOL: [u8; 16] = [0x13; 16];

fn request() -> StoragePoolAdopt {
    StoragePoolAdopt {
        request_id: 9,
        mount: "/mnt/kingston1tb".to_owned(),
        fs_uuid: UUID.to_vec(),
    }
}

/// ALLOW: the request and each result form round-trip through one SCC packet each, and pass their checks.
#[test]
fn the_request_and_every_result_round_trip() {
    let q = ScBody::StoragePoolAdopt(request());
    assert_eq!(
        decode_packet(&encode_packet(q.clone()).unwrap()).unwrap(),
        q
    );
    assert_eq!(check_adopt(&request()), Ok(UUID));
    for a in [
        AdoptAnswer::Adopted {
            pool_id: POOL,
            fs_uuid: UUID,
        },
        AdoptAnswer::AlreadyAdopted {
            pool_id: POOL,
            fs_uuid: UUID,
        },
        AdoptAnswer::Refused {
            code: "PF_ADOPT_NOT_XFS".to_owned(),
        },
    ] {
        let r = ScBody::StoragePoolAdoptResult(adopt_result(9, &a));
        let back = decode_packet(&encode_packet(r.clone()).unwrap()).unwrap();
        assert_eq!(back, r);
        let ScBody::StoragePoolAdoptResult(back) = back else {
            panic!("not a result")
        };
        assert_eq!(check_adopt_result(&back, 9), Ok(a));
    }
    // the request's Debug names no path
    assert!(!format!("{:?}", request()).contains("kingston"));
}

/// DENY: a request with request_id 0, an empty, over-long or control-holding mount, or an fs UUID that is not 16
/// non-zero bytes is refused.
#[test]
fn a_request_breaking_a_field_rule_is_refused() {
    let r = StoragePoolAdopt {
        request_id: 0,
        ..request()
    };
    assert_eq!(check_adopt(&r), Err(AdoptRefusal::RequestId));
    for mount in [
        String::new(),
        "/".repeat(MAX_MOUNT_BYTES + 1),
        "/mnt/a\nb".to_owned(),
    ] {
        let r = StoragePoolAdopt { mount, ..request() };
        assert_eq!(check_adopt(&r), Err(AdoptRefusal::Mount));
    }
    let r = StoragePoolAdopt {
        mount: "/".repeat(MAX_MOUNT_BYTES),
        ..request()
    };
    assert_eq!(check_adopt(&r), Ok(UUID));
    for uuid in [vec![], vec![1; 15], vec![1; 17], vec![0; 16]] {
        let r = StoragePoolAdopt {
            fs_uuid: uuid,
            ..request()
        };
        assert_eq!(check_adopt(&r), Err(AdoptRefusal::Id));
    }
}

/// DENY: a result of another request, an unknown outcome, a success without IDs or with an error, and a refusal with
/// IDs or without a code form are refused.
#[test]
fn a_result_breaking_a_field_rule_is_refused() {
    let ok = adopt_result(
        9,
        &AdoptAnswer::Adopted {
            pool_id: POOL,
            fs_uuid: UUID,
        },
    );
    assert_eq!(check_adopt_result(&ok, 8), Err(AdoptRefusal::RequestId));
    let zero = StoragePoolAdoptResult {
        request_id: 0,
        ..ok.clone()
    };
    assert_eq!(check_adopt_result(&zero, 0), Err(AdoptRefusal::RequestId));
    for outcome in [0, 4, u32::MAX] {
        let r = StoragePoolAdoptResult {
            outcome,
            ..ok.clone()
        };
        assert_eq!(check_adopt_result(&r, 9), Err(AdoptRefusal::Outcome));
    }
    let r = StoragePoolAdoptResult {
        pool_id: vec![0; 16],
        ..ok.clone()
    };
    assert_eq!(check_adopt_result(&r, 9), Err(AdoptRefusal::Id));
    let r = StoragePoolAdoptResult {
        fs_uuid: Vec::new(),
        ..ok.clone()
    };
    assert_eq!(check_adopt_result(&r, 9), Err(AdoptRefusal::Id));
    let r = StoragePoolAdoptResult {
        error: "PF_IO".to_owned(),
        ..ok.clone()
    };
    assert_eq!(check_adopt_result(&r, 9), Err(AdoptRefusal::Error));
    let refused = adopt_result(
        9,
        &AdoptAnswer::Refused {
            code: "PF_ADOPT_NOT_XFS".to_owned(),
        },
    );
    let r = StoragePoolAdoptResult {
        pool_id: POOL.to_vec(),
        ..refused.clone()
    };
    assert_eq!(check_adopt_result(&r, 9), Err(AdoptRefusal::Error));
    for bad in ["", "pf_lower", "PF SPACE", &"E".repeat(65)] {
        let r = StoragePoolAdoptResult {
            error: bad.to_owned(),
            ..refused.clone()
        };
        assert_eq!(check_adopt_result(&r, 9), Err(AdoptRefusal::Error), "{bad}");
    }
}

/// What the stand-in storage answers an adoption with (`None`: nothing).
type Answerer = Box<dyn FnMut(&StoragePoolAdopt) -> Option<ScBody>>;

/// A storage role behind one session: answers `Hello` with `ack` and each adoption with `answer(request)`.
struct Storage {
    ack: HelloAck,
    answer: Answerer,
    out: VecDeque<Vec<u8>>,
}

impl SccTransport for Storage {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        match decode_packet(packet).unwrap() {
            ScBody::Hello(_) => self
                .out
                .push_back(encode_packet(ScBody::HelloAck(self.ack.clone())).unwrap()),
            ScBody::StoragePoolAdopt(q) => {
                if let Some(b) = (self.answer)(&q) {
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

fn storage(
    role: Role,
    answer: impl FnMut(&StoragePoolAdopt) -> Option<ScBody> + 'static,
) -> Storage {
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
    }
}

fn token() -> InstanceToken {
    InstanceToken::from_wire(&[5; 32]).unwrap()
}

/// ALLOW: the session sends the request as given and returns the paired answer; the session stays usable.
#[test]
fn the_session_returns_the_paired_answer() {
    let t = storage(Role::Storage, |q| {
        assert_eq!(q.mount, "/mnt/kingston1tb");
        assert_eq!(q.fs_uuid, UUID.to_vec());
        Some(ScBody::StoragePoolAdoptResult(adopt_result(
            q.request_id,
            &AdoptAnswer::AlreadyAdopted {
                pool_id: POOL,
                fs_uuid: UUID,
            },
        )))
    });
    let mut s = SccSession::open(t, &token(), Role::Storage).unwrap();
    assert_eq!(
        s.storage_pool_adopt(9, "/mnt/kingston1tb", UUID),
        Ok(AdoptAnswer::AlreadyAdopted {
            pool_id: POOL,
            fs_uuid: UUID
        })
    );
    assert!(!s.broken());
}

/// DENY: another request's answer or no answer breaks the session; a malformed answer is `AdoptRefused` and breaks it
/// too (storage may have acted); a malformed request and a non-storage role send nothing.
#[test]
fn the_session_refuses_an_unpaired_or_malformed_answer() {
    let other = |_: &StoragePoolAdopt| {
        Some(ScBody::StoragePoolAdoptResult(adopt_result(
            1,
            &AdoptAnswer::Refused {
                code: "PF_IO".to_owned(),
            },
        )))
    };
    let mut s = SccSession::open(storage(Role::Storage, other), &token(), Role::Storage).unwrap();
    assert_eq!(
        s.storage_pool_adopt(9, "/mnt/a", UUID),
        Err(ProductDispatchError::Unavailable)
    );
    assert!(s.broken());
    let mut s =
        SccSession::open(storage(Role::Storage, |_| None), &token(), Role::Storage).unwrap();
    assert_eq!(
        s.storage_pool_adopt(9, "/mnt/a", UUID),
        Err(ProductDispatchError::Unavailable)
    );
    let bad = |q: &StoragePoolAdopt| {
        Some(ScBody::StoragePoolAdoptResult(StoragePoolAdoptResult {
            request_id: q.request_id,
            outcome: 7,
            ..StoragePoolAdoptResult::default()
        }))
    };
    let mut s = SccSession::open(storage(Role::Storage, bad), &token(), Role::Storage).unwrap();
    assert_eq!(
        s.storage_pool_adopt(9, "/mnt/a", UUID),
        Err(ProductDispatchError::AdoptRefused(AdoptRefusal::Outcome))
    );
    // storage answered, but not in a form the agent can read: it may have adopted, so the session stays broken
    assert!(s.broken());
    let mut s =
        SccSession::open(storage(Role::Storage, |_| None), &token(), Role::Storage).unwrap();
    assert_eq!(
        s.storage_pool_adopt(9, "", UUID),
        Err(ProductDispatchError::AdoptRefused(AdoptRefusal::Mount))
    );
    assert_eq!(
        s.storage_pool_adopt(9, "/mnt/a", [0; 16]),
        Err(ProductDispatchError::AdoptRefused(AdoptRefusal::Id))
    );
    assert!(!s.broken());
    let mut s = SccSession::open(storage(Role::Kms, |_| None), &token(), Role::Kms).unwrap();
    assert_eq!(
        s.storage_pool_adopt(9, "/mnt/a", UUID),
        Err(ProductDispatchError::NotOffered)
    );
}
