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
fn try_send_never_blocks_and_a_full_socket_sends_nothing() {
    let d = scratch("try");
    let path = d.join("rpc.sock");
    let l = SeqpacketListener::bind(&path, 0o600).expect("bind");
    let c = connect(&path).expect("connect");
    let s = l.accept().expect("accept");
    // PRESERVE: with room, the packet goes out whole and arrives as one packet.
    assert!(c.try_send(&[1u8; 1000]).expect("try_send"));
    let mut buf = vec![0u8; 65_536];
    assert_eq!(s.recv(&mut buf).expect("recv"), 1000);
    // Fill the socket with 60 KiB packets (the lb's window frames) while nobody reads: a full socket answers
    // `false` at once instead of blocking this thread (the test would hang here otherwise).
    let packet = vec![0xC3u8; 61_440];
    let mut queued = 0usize;
    while c.try_send(&packet).expect("try_send") {
        queued += 1;
        assert!(queued < 10_000, "the socket never filled");
    }
    assert!(queued > 0, "not even one packet fitted");
    // DENY: the refused packet was not sent in part: exactly `queued` whole packets are waiting.
    for _ in 0..queued {
        assert_eq!(s.recv(&mut buf).expect("recv"), packet.len());
    }
    // PRESERVE: once the peer has read, the same call sends again.
    assert!(c.try_send(b"after").expect("try_send"));
    let n = s.recv(&mut buf).expect("recv");
    assert_eq!(&buf[..n], b"after");
    // DENY: an empty packet is refused as by `send`.
    assert!(matches!(
        c.try_send(&[]),
        Err(SeqpacketError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput
    ));
    std::fs::remove_dir_all(&d).expect("cleanup");
}

#[test]
fn a_vectored_send_is_one_packet_of_its_parts_in_order_or_nothing() {
    use std::io::IoSlice;
    let d = scratch("vec");
    let path = d.join("rpc.sock");
    let l = SeqpacketListener::bind(&path, 0o600).expect("bind");
    let c = connect(&path).expect("connect");
    let s = l.accept().expect("accept");
    let mut buf = vec![0u8; 65_536];
    // PRESERVE: three parts (an empty one among them) arrive as ONE packet, joined in order; the next send is the next
    // packet, so the boundary is the call's.
    let body = vec![0x5Au8; 4096];
    let parts = [
        IoSlice::new(b"head"),
        IoSlice::new(&body),
        IoSlice::new(&[]),
        IoSlice::new(b"tail"),
    ];
    c.send_vectored(&parts).expect("send_vectored");
    assert!(
        c.try_send_vectored(&[IoSlice::new(b"second")])
            .expect("try_send_vectored")
    );
    let n = s.recv(&mut buf).expect("recv");
    let mut want = b"head".to_vec();
    want.extend_from_slice(&body);
    want.extend_from_slice(b"tail");
    assert_eq!(&buf[..n], &want[..]);
    let n = s.recv(&mut buf).expect("recv");
    assert_eq!(&buf[..n], b"second");
    // DENY: parts that total nothing are refused (they would read as a close), by both calls.
    for r in [
        c.send_vectored(&[IoSlice::new(&[]), IoSlice::new(&[])])
            .map(|()| true),
        c.try_send_vectored(&[]),
    ] {
        assert!(
            matches!(r, Err(SeqpacketError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput)
        );
    }
    // DENY: a full socket answers `false` and sends nothing in part: only whole packets are queued.
    let half = vec![0xC3u8; 30_720];
    let packet = [IoSlice::new(&half), IoSlice::new(&half)];
    let mut queued = 0usize;
    while c.try_send_vectored(&packet).expect("try_send_vectored") {
        queued += 1;
        assert!(queued < 10_000, "the socket never filled");
    }
    assert!(queued > 0, "not even one packet fitted");
    for _ in 0..queued {
        assert_eq!(s.recv(&mut buf).expect("recv"), 61_440);
    }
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

// Per SEAM-09 §3.13 "Loans", a descriptor sent with a packet arrives with that packet and no other
#[test]
fn a_descriptor_travels_with_its_packet_only() {
    let d = scratch("fd");
    let path = d.join("rpc.sock");
    let l = SeqpacketListener::bind(&path, 0o660).expect("bind");
    let c = connect(&path).expect("connect");
    let s = l.accept().expect("accept");
    let file = std::fs::File::open("/proc/self/exe").expect("open");
    c.send(b"before").expect("send");
    c.send_vectored_with_fd(&[IoSlice::new(b"with "), IoSlice::new(b"fd")], file.as_fd())
        .expect("send fd");
    c.send(b"after").expect("send");
    let mut buf = [0u8; 64];
    let (n, fd) = s.recv_with_fd(&mut buf).expect("recv");
    assert_eq!((&buf[..n], fd.is_none()), (&b"before"[..], true));
    let (n, fd) = s.recv_with_fd(&mut buf).expect("recv");
    assert_eq!(&buf[..n], b"with fd");
    let got = rustix::fs::fstat(fd.expect("the packet's descriptor")).expect("fstat");
    let want = rustix::fs::fstat(&file).expect("fstat");
    assert_eq!((got.st_dev, got.st_ino), (want.st_dev, want.st_ino));
    let (n, fd) = s.recv_with_fd(&mut buf).expect("recv");
    assert_eq!((&buf[..n], fd.is_none()), (&b"after"[..], true));
    // a packet over the buffer is still refused whole when it carries a descriptor
    c.try_send_vectored_with_fd(&[IoSlice::new(&[7u8; 100])], file.as_fd())
        .expect("send");
    assert!(matches!(
        s.recv_with_fd(&mut buf),
        Err(SeqpacketError::Truncated { len: 100 })
    ));
    std::fs::remove_dir_all(&d).expect("cleanup");
}
