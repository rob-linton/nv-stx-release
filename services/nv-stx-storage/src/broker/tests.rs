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
    assert_eq!(
        admit(1000, ids(1000, 65534), None),
        Some(ServiceRole::Agent)
    );
    // DENY: another uid, root included, and every uid under an unmapped view
    assert_eq!(admit(1001, ids(1000, 65534), None), None);
    assert_eq!(admit(0, ids(1000, 65534), None), None);
    assert_eq!(admit(65534, ids(65534, 65534), None), None);
}

/// The card's split accounts (q115: storage as `nvstx-storage` 997, the agent as `nvstx-agent` 998).
/// ALLOW: the agent account's uid, and still this process's own. DENY: another service account (the lb's), root,
/// an unmapped peer, and the agent's uid itself under an unmapped view of uids.
#[test]
fn the_split_agent_account_is_the_agent_and_no_other_uid_is() {
    let storage = ids(997, 65534);
    assert_eq!(admit(998, storage, Some(998)), Some(ServiceRole::Agent));
    assert_eq!(admit(997, storage, Some(998)), Some(ServiceRole::Agent));
    for other in [996, 0, 65534, 1000] {
        assert_eq!(admit(other, storage, Some(998)), None, "uid {other}");
    }
    assert_eq!(
        admit(998, ids(65534, 65534), Some(998)),
        None,
        "unmapped view"
    );
}

/// `agent_account_uid` reads the `nvstx-agent` uid from `/etc/passwd` text: the split account's uid; `None` when it
/// is this process's own (the bed's one account) or absent; `None` too, failing closed, for a malformed file, a name
/// listed twice, a uid two accounts share, or uid 0.
#[test]
fn the_agent_account_uid_comes_from_passwd_and_fails_closed() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  nvstx-storage:x:997:997::/var/lib/nv-stx:/usr/sbin/nologin\n\
                  nvstx-agent:x:998:998::/var/lib/nv-stx:/usr/sbin/nologin\n\
                  nvstx-lb:x:996:996::/var/lib/nv-stx:/usr/sbin/nologin\n";
    assert_eq!(agent_account_uid(passwd, 997), Some(998));
    assert_eq!(
        agent_account_uid(passwd, 998),
        None,
        "this process is the agent account"
    );
    assert_eq!(
        agent_account_uid("ubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n", 1000),
        None,
        "the bed: no nvstx-agent account"
    );
    for bad in [
        "nvstx-agent:x:998\n",
        "nvstx-agent:x:998:998::/:/x\nnvstx-agent:x:999:999::/:/x\n",
        "nvstx-agent:x:998:998::/:/x\nnvstx-lb:x:998:998::/:/x\n",
        "nvstx-agent:x:0:0::/:/x\n",
    ] {
        assert_eq!(agent_account_uid(bad, 997), None, "{bad:?}");
    }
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

/// DENY through the real socket: a peer whose uid is neither this process's nor the nvstx-agent account's is closed
/// before a byte is read, and nothing is served. The listener's ids are pinned so the test's own uid is that foreign
/// peer (the kernel's SO_PEERCRED still decides); ALLOW through the socket is
/// `the_agent_is_served_frame_by_frame_and_the_socket_goes_at_stop`.
#[test]
fn a_peer_that_is_neither_storage_nor_the_agent_account_is_closed_unserved() {
    let me = proc_ids::current().unwrap();
    let other = |n: u32| me.euid.wrapping_add(n).max(1);
    let rt = scratch("foreign");
    let rec = Arc::new(Recorder::default());
    let pinned = ProcessIds {
        euid: other(1),
        overflow: me.overflow,
    };
    let l = BrokerListener::start_with(
        &rt,
        Arc::clone(&rec) as Arc<dyn BrokerServe>,
        pinned,
        Some(other(2)),
    )
    .unwrap();
    let mut s = UnixStream::connect(rt.join(STORAGE_BROKER_SOCKET)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // the request may or may not be written before the close; either way no answer comes back
    let _ = s.write_all(&frame_header(3, REQUEST_MAX).unwrap());
    let _ = s.write_all(b"one");
    let mut buf = [0u8; 1];
    assert!(
        matches!(s.read(&mut buf), Ok(0) | Err(_)),
        "closed, no answer"
    );
    assert!(rec.0.lock().unwrap().is_empty(), "nothing served");
    l.stop();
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
    // OQ-D0-17 (B) slice 1: the meta-health read takes the short bound, which CP-019's own read budget fits under, and
    // only it skips the search barrier
    let health = nv_stx_metadata::broker::encode_meta_health_request(
        &nv_stx_metadata::broker::MetaHealthRequest::default(),
    );
    assert_eq!(bound_for(&health), CALL_BOUND);
    assert!(nv_stx_cp_019_tikv_metadata::meta_health::READ_BUDGET < CALL_BOUND);
    assert!(is_meta_health(&health));
    assert!(!is_meta_health(&req(BrokerOp::ListIndexes(ListIndexes {
        bucket
    }))));
    assert!(!is_meta_health(b"\x0a\x01"));
    // OQ-D0-17 (B) slice 3: the member-roll call takes the same bound and skips the barrier too
    let roll = nv_stx_metadata::broker::encode_meta_roll_request(
        &nv_stx_metadata::broker::MetaRollRequest {
            trace: None,
            action: nv_stx_metadata::broker::RollAction::Drain,
            member: nv_stx_metadata::broker::RollMember::Store(1),
            holder: [0x0A; 16],
        },
    )
    .unwrap();
    assert_eq!(bound_for(&roll), CALL_BOUND);
    assert!(is_meta_health(&roll));
    // the agent's COUNT_CALL_TIMEOUT (9 s, checked there against its own HEAD_TIMEOUT)
    assert!(COUNT_CALL_BOUND < std::time::Duration::from_secs(9));
}
