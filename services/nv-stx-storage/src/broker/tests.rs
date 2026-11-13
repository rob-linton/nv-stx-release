//! storage.broker.local: the peer rule (deny and allow) and the socket served end to end over a real Unix socket.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Mutex;

use nv_stx_metadata::broker::{ANSWER_MAX, decode_answer, read_frame_header};

use super::*;

const fn ids(euid: u32, overflow: u32) -> ProcessIds {
    ProcessIds { euid, overflow }
}

#[test]
fn only_this_process_uid_is_the_agent() {
    // ALLOW: the bed's one account
    assert_eq!(admit(1000, ids(1000, 65534)), Some(ServiceRole::Agent));
    // DENY: another uid, root included, and every uid under an unmapped view
    assert_eq!(admit(1001, ids(1000, 65534)), None);
    assert_eq!(admit(0, ids(1000, 65534)), None);
    assert_eq!(admit(65534, ids(65534, 65534)), None);
}

/// Records each call's role and body, and answers a fixed refusal.
#[derive(Default)]
struct Recorder(Mutex<Vec<(ServiceRole, Vec<u8>)>>);

impl BrokerServe for Recorder {
    fn serve_broker(&self, role: ServiceRole, body: &[u8]) -> Vec<u8> {
        self.0.lock().unwrap().push((role, body.to_vec()));
        refusal(err::ERR_CONCEALED_NOT_FOUND)
    }
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-broker-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
    d
}

fn call(s: &mut UnixStream, body: &[u8]) -> Vec<u8> {
    s.write_all(&frame_header(body.len(), REQUEST_MAX).unwrap())
        .unwrap();
    s.write_all(body).unwrap();
    let mut h = [0u8; FRAME_HEADER_LEN];
    s.read_exact(&mut h).unwrap();
    let mut a = vec![0u8; read_frame_header(&h, ANSWER_MAX).unwrap()];
    s.read_exact(&mut a).unwrap();
    a
}

#[test]
fn the_agent_is_served_frame_by_frame_and_the_socket_goes_at_stop() {
    let rt = scratch("serve");
    let rec = Arc::new(Recorder::default());
    let l = BrokerListener::start(&rt, Arc::clone(&rec) as Arc<dyn BrokerServe>).unwrap();
    let path = rt.join(STORAGE_BROKER_SOCKET);
    // the socket 0660 in its own 0750 directory (SEAM-19 §3.9)
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o660);
    assert_eq!(mode(path.parent().unwrap()), 0o750);
    let mut s = UnixStream::connect(&path).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // two requests on one connection, answered in order
    for body in [b"one".as_slice(), b"two".as_slice()] {
        let a = call(&mut s, body);
        assert_eq!(
            decode_answer(&a).unwrap(),
            BrokerAnswer::Refused(err::ERR_CONCEALED_NOT_FOUND)
        );
    }
    let seen = rec.0.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![
            (ServiceRole::Agent, b"one".to_vec()),
            (ServiceRole::Agent, b"two".to_vec())
        ]
    );
    drop(s);
    l.stop();
    assert!(!path.exists(), "the socket file is removed at stop");
    let _ = std::fs::remove_dir_all(&rt);
}

#[test]
fn a_frame_over_its_bound_closes_the_connection_unread() {
    let rt = scratch("bound");
    let rec = Arc::new(Recorder::default());
    let l = BrokerListener::start(&rt, Arc::clone(&rec) as Arc<dyn BrokerServe>).unwrap();
    let mut s = UnixStream::connect(rt.join(STORAGE_BROKER_SOCKET)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut h = [0u8; FRAME_HEADER_LEN];
    h[..4].copy_from_slice(b"NVMB");
    h[4..].copy_from_slice(&(REQUEST_MAX + 1).to_be_bytes());
    s.write_all(&h).unwrap();
    let mut buf = [0u8; 1];
    // DENY: closed (EOF) with nothing served; ALLOW is the test above
    assert_eq!(s.read(&mut buf).unwrap(), 0);
    assert!(rec.0.lock().unwrap().is_empty());
    l.stop();
    let _ = std::fs::remove_dir_all(&rt);
}

/// S4.2 C2: a version count runs under the long bound, every other call (and an undecodable body) under the short one,
/// and the bounds nest: the broker's count deadline < this host's count bound < the agent's wait.
#[test]
fn a_version_count_gets_the_long_bound_and_nothing_else_does() {
    use nv_stx_metadata::broker::{
        BrokerOp, BrokerRequest, CountVersions, ListIndexes, encode_request,
    };
    use nv_stx_types::NamespaceScope;
    use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId, TenantId};
    let req = |op| {
        encode_request(&BrokerRequest {
            principal: PrincipalId::from_bytes([0x41; 16]).unwrap(),
            scope: NamespaceScope {
                tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
                namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
            },
            trace: None,
            op,
        })
        .unwrap()
    };
    let bucket = BucketId::from_bytes([0x42; 16]).unwrap();
    assert_eq!(
        bound_for(&req(BrokerOp::CountVersions(CountVersions { bucket }))),
        COUNT_CALL_BOUND
    );
    assert_eq!(
        bound_for(&req(BrokerOp::ListIndexes(ListIndexes { bucket }))),
        CALL_BOUND
    );
    assert_eq!(bound_for(b"\x0a\x01"), CALL_BOUND);
    assert!(CALL_BOUND < COUNT_CALL_BOUND);
    // the agent's COUNT_CALL_TIMEOUT (9 s, checked there against its own HEAD_TIMEOUT)
    assert!(COUNT_CALL_BOUND < std::time::Duration::from_secs(9));
}
