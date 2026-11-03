//! Both halves of the SEQPACKET helper, over real sockets in a private scratch directory.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

use super::*;

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-seqpacket-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    d
}

#[test]
fn packets_keep_their_boundaries_and_the_peer_is_known() {
    let d = scratch("ok");
    let path = d.join("rpc.sock");
    let l = SeqpacketListener::bind(&path, 0o660).expect("bind");
    // The socket file carries the requested mode (SEAM-12 0x0021: 0660).
    assert_eq!(
        std::fs::metadata(&path).expect("meta").mode() & 0o777,
        0o660
    );
    let c = connect(&path).expect("connect");
    let s = l.accept().expect("accept");
    // PRESERVE: two packets arrive as two packets, byte for byte, in order.
    c.send(b"first frame").expect("send");
    c.send(&[0xA5; 300]).expect("send");
    let mut buf = [0u8; 512];
    let n = s.recv(&mut buf).expect("recv");
    assert_eq!(&buf[..n], b"first frame");
    let n = s.recv(&mut buf).expect("recv");
    assert_eq!(&buf[..n], &[0xA5; 300][..]);
    // Both ends see this process as the peer (SO_PEERCRED).
    let me = std::process::id();
    let pc = s.peer_cred().expect("cred");
    assert_eq!(u32::try_from(pc.pid).expect("pid"), me);
    assert_eq!(c.peer_cred().expect("cred").uid, pc.uid);
    // The other direction works too.
    s.send(b"ack").expect("send");
    let n = c.recv(&mut buf).expect("recv");
    assert_eq!(&buf[..n], b"ack");
    std::fs::remove_dir_all(&d).expect("cleanup");
}

#[test]
fn an_oversized_packet_is_refused_not_cut_and_a_close_is_reported() {
    let d = scratch("trunc");
    let path = d.join("rpc.sock");
    let l = SeqpacketListener::bind(&path, 0o600).expect("bind");
    let c = connect(&path).expect("connect");
    let s = l.accept().expect("accept");
    c.send(&[7u8; 100]).expect("send");
    // DENY: a 100-byte packet into a 64-byte buffer is Truncated with its real length, never 64 bytes of it.
    let mut small = [0u8; 64];
    match s.recv(&mut small) {
        Err(SeqpacketError::Truncated { len }) => assert_eq!(len, 100),
        other => panic!("expected Truncated, got {other:?}"),
    }
    // PRESERVE: a packet of exactly the buffer's size is accepted.
    c.send(&[9u8; 64]).expect("send");
    assert_eq!(s.recv(&mut small).expect("recv"), 64);
    // DENY: an empty packet is refused at the sender (the receiver would read it as a close) ...
    assert!(matches!(
        c.send(&[]),
        Err(SeqpacketError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput
    ));
    // ... PRESERVE: and nothing was sent, so the next packet is the next one read, not a close.
    c.send(b"after").expect("send");
    let n = s.recv(&mut small).expect("recv");
    assert_eq!(&small[..n], b"after");
    // DENY: a closed peer is Closed, never a zero-length frame.
    drop(c);
    assert!(matches!(s.recv(&mut small), Err(SeqpacketError::Closed)));
    std::fs::remove_dir_all(&d).expect("cleanup");
}

#[test]
fn bind_never_replaces_an_existing_file_and_connect_to_nothing_fails() {
    let d = scratch("exists");
    let path = d.join("rpc.sock");
    std::fs::write(&path, b"not a socket").expect("write");
    // DENY: an existing path is the caller's to judge; bind refuses and leaves it as it was.
    assert!(SeqpacketListener::bind(&path, 0o660).is_err());
    assert_eq!(std::fs::read(&path).expect("read"), b"not a socket");
    // DENY: nothing listening at a path.
    assert!(connect(&d.join("absent.sock")).is_err());
    std::fs::remove_dir_all(&d).expect("cleanup");
}
