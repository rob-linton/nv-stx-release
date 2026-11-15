//! WP-M0-13 task 1 probe (test tooling, `artifact_kind = "example"`, never packaged; SEAM-01 INV-WS-50): same-DPU
//! local IPC between two processes. SEQPACKET control socket plus one STREAM payload channel per (session,
//! namespace), `SO_PEERCRED` on both, a single-use token bound on the control session, windows framed by the SEAM-09
//! window header v1 (`nv_stx_transport::local_ipc::channel`). It reports throughput, per-window latency and copy
//! counts as JSON lines.
//!
//! Modes:
//!   selftest [--dir D] [--windows N]                  one process, two threads, the same uid (off-card harness)
//!   server --dir D --expect-uid U [--windows N]       the storage side (card run: the service uid)
//!   client --dir D [--windows N]                      the lb side (card run: the second local account)
//!   client --dir D --expect-refused                   a wrong-uid peer: exit 0 only if the server refuses it
//!
//! Card run (S0.13 task 1, two uids): `server --shared-dir` makes the directory 0711 (others may traverse, never
//! list) and the two sockets 0666 once bound, so a peer of any uid can connect and `SO_PEERCRED` is the only gate:
//! the F60 pair is then a real wrong-uid refusal (`--expect-refused`, run as another uid) followed by the expected
//! uid's acceptance on the same listener. Without `--shared-dir` the directory stays 0700 (same-uid runs).
//!
//! Labels: off-card output is `harness-health-only`, never DPU evidence. The bind frame (`NVPB`, token, version) is
//! probe-local framing, not the SEAM-09 `PayloadChannelBind` v1 format, which is not written yet (design note S1).
//! The probe binds only inside its own 0700 directory, never on a listener-registry path (design note S2).
//! Copy counts are counted from the probe's own buffers (one user-space copy per side), not measured: phase 1 copies
//! payload through the socket, so this is never a zero-copy claim (SEAM-09 INV-TR-42).

use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nv_stx_transport::local_ipc::channel::{Crc32c, Reader, StreamBinding, Writer};
use nv_stx_transport::local_ipc::peer::{PeerCred, check_payload_peer};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketType, accept, bind, connect, listen,
    recv, send, socket, sockopt,
};

type R<T> = Result<T, Box<dyn Error>>;

const SIZES: [u32; 3] = [64 << 10, 1 << 20, 16 << 20];
const BIND_MAGIC: &[u8; 4] = b"NVPB";
const CLASS_RAW: u16 = 0x0401;

fn cred(fd: impl AsFd) -> R<PeerCred> {
    let c = sockopt::socket_peercred(fd)?;
    Ok(PeerCred {
        pid: c.pid.as_raw_pid(),
        uid: c.uid.as_raw(),
        gid: c.gid.as_raw(),
    })
}

fn listener(path: &Path, ty: SocketType) -> R<OwnedFd> {
    let fd = socket(AddressFamily::UNIX, ty, None)?;
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    listen(&fd, 8)?;
    Ok(fd)
}

/// The control (SEQPACKET) and payload (STREAM) listeners in `dir`. With `shared` both socket files are made 0666
/// once bound, so any local uid may connect and only the `SO_PEERCRED` check decides (the property under test).
fn listeners(dir: &Path, shared: bool) -> R<(OwnedFd, OwnedFd)> {
    let (cp, pp) = (dir.join("control.sock"), dir.join("payload.sock"));
    let ctl = listener(&cp, SocketType::SEQPACKET)?;
    let pay = listener(&pp, SocketType::STREAM)?;
    if shared {
        for p in [&cp, &pp] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o666))?;
        }
    }
    Ok((ctl, pay))
}

fn dial(path: &Path, ty: SocketType) -> R<OwnedFd> {
    let fd = socket(AddressFamily::UNIX, ty, None)?;
    connect(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(fd)
}

fn token() -> R<[u8; 32]> {
    let mut t = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut t)?;
    Ok(t)
}

fn bind_frame(t: &[u8; 32]) -> [u8; 40] {
    let mut f = [0u8; 40];
    f[..4].copy_from_slice(BIND_MAGIC);
    f[4..36].copy_from_slice(t);
    f[36..].copy_from_slice(&1u32.to_le_bytes());
    f
}

/// The probe's private directory: created mode 0700, and its mode is checked (harness health).
fn private_dir(dir: &Path) -> R<u32> {
    probe_dir(dir, false)
}

/// This process's effective uid: the owner of `/proc/self` (no rustix `process` feature in this crate).
fn own_uid() -> R<u32> {
    Ok(fs::metadata("/proc/self")?.uid())
}

/// The probe's directory: 0700, or with `shared` (the two-uid card run) exactly 0711 and owned by this process's
/// uid, so another uid can reach the sockets by name but never list or create entries. Checked after creation
/// (harness health): a directory that is not exactly that is NO DATA.
fn probe_dir(dir: &Path, shared: bool) -> R<u32> {
    let want = if shared { 0o711 } else { 0o700 };
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(dir)?;
    if shared {
        fs::set_permissions(dir, fs::Permissions::from_mode(want))?;
    }
    let m = fs::metadata(dir)?;
    if shared && (m.permissions().mode() & 0o777 != want || m.uid() != own_uid()?) {
        return Err(format!(
            "NO_DATA: {} is not 0711 and ours (mode {:o}, uid {})",
            dir.display(),
            m.permissions().mode(),
            m.uid()
        )
        .into());
    }
    if !shared && m.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "NO_DATA: {} is not private (mode {:o})",
            dir.display(),
            m.permissions().mode()
        )
        .into());
    }
    Ok(m.uid())
}

#[derive(Default)]
struct ServerReport {
    refused_unexpected_uid: u32,
    /// The uid of every refused control peer, in order (the card run's F60 record).
    refused_uids: Vec<u32>,
    accepted_uid: Option<u32>,
    refused_payload_peer: u32,
    refused_token_reuse: u32,
    cases: Vec<String>,
}

/// One server session: accepts control connections until one passes the uid check (counting refusals), binds the
/// payload channel by token, measures every size, then checks the token is single use.
fn serve(
    dir: &Path,
    expect_uid: u32,
    windows: u32,
    simulate_refusals: u32,
    shared: bool,
) -> R<ServerReport> {
    let (ctl, pay) = listeners(dir, shared)?;
    let mut rep = ServerReport::default();
    let mut simulated = simulate_refusals;
    let (c, cc) = loop {
        let c = accept(&ctl)?;
        let cc = cred(&c)?;
        // The F60 pair: the wrong uid is refused on this listener before the expected uid is accepted. Off card the
        // wrong peer is simulated by checking the first connection against a different expected uid.
        let want = if simulated > 0 {
            expect_uid.wrapping_add(1)
        } else {
            expect_uid
        };
        match check_payload_peer(want, cc, cc) {
            Ok(()) => break (c, cc),
            Err(_) => {
                rep.refused_unexpected_uid += 1;
                rep.refused_uids.push(cc.uid);
                simulated = simulated.saturating_sub(1);
                send(&c, b"REFUSED", SendFlags::empty())?;
            }
        }
    };
    rep.accepted_uid = Some(cc.uid);
    let t = token()?;
    send(&c, &t, SendFlags::empty())?;
    // The payload channel: the same peer as the control session, and the token as its first frame.
    let (p, pc) = {
        let p = accept(&pay)?;
        let pc = cred(&p)?;
        (p, pc)
    };
    if check_payload_peer(expect_uid, cc, pc).is_err() {
        rep.refused_payload_peer += 1;
        return Err("NO_DATA: payload peer differs from the control peer".into());
    }
    let mut ps = UnixStream::from(p);
    let mut first = [0u8; 40];
    ps.read_exact(&mut first)?;
    if first != bind_frame(&t) {
        return Err("NO_DATA: payload bind frame does not carry the session token".into());
    }
    let mut buf = vec![0u8; SIZES[SIZES.len() - 1] as usize];
    for (i, &size) in SIZES.iter().enumerate() {
        let b = StreamBinding {
            stream_id: i as u64 + 1,
            execution_gen: 1,
            class: CLASS_RAW,
            window: size,
        };
        let mut rd = Reader::new(&mut ps, b, Some(&Crc32c));
        let start = Instant::now();
        let mut bytes = 0u64;
        let mut n = 0u32;
        loop {
            let got = rd
                .recv(&mut buf[..size as usize])
                .map_err(|e| format!("stream {i}: {e:?}"))?;
            bytes += got.len as u64;
            n += 1;
            // Per-window acknowledgement on the control session: the client times send -> ack.
            send(&c, &got.window_seq.to_le_bytes(), SendFlags::empty())?;
            if got.end_of_stream {
                break;
            }
        }
        let secs = start.elapsed().as_secs_f64();
        if n != windows {
            return Err(
                format!("NO_DATA: size {size}: {n} windows received, {windows} sent").into(),
            );
        }
        rep.cases.push(format!(
            "{{\"side\":\"server\",\"window\":{size},\"windows\":{n},\"credits\":1,\"bytes\":{bytes},\
             \"secs\":{secs:.6},\"mib_per_s\":{:.1}}}",
            bytes as f64 / (1u64 << 20) as f64 / secs.max(1e-9)
        ));
    }
    // Single use: a second payload connection presenting the same token is refused.
    let p2 = accept(&pay)?;
    let mut p2s = UnixStream::from(p2);
    let mut again = [0u8; 40];
    if p2s.read_exact(&mut again).is_ok() && again == bind_frame(&t) {
        rep.refused_token_reuse += 1;
        p2s.write_all(b"REFUSED")?;
    }
    Ok(rep)
}

#[derive(Default)]
struct ClientReport {
    refused_before_accept: u32,
    reuse_refused: bool,
    cases: Vec<String>,
}

fn client(dir: &Path, windows: u32, attempts: u32) -> R<ClientReport> {
    let mut rep = ClientReport::default();
    let mut t = [0u8; 32];
    let mut c = None;
    for _ in 0..attempts {
        let fd = dial(&dir.join("control.sock"), SocketType::SEQPACKET)?;
        let (n, _) = recv(&fd, &mut t[..], RecvFlags::empty())?;
        if n == 32 {
            c = Some(fd);
            break;
        }
        rep.refused_before_accept += 1;
    }
    let c = c.ok_or("NO_DATA: control session never accepted")?;
    let mut ps = UnixStream::from(dial(&dir.join("payload.sock"), SocketType::STREAM)?);
    ps.write_all(&bind_frame(&t))?;
    let payload: Vec<u8> = (0..SIZES[SIZES.len() - 1])
        .map(|i| (i % 251) as u8)
        .collect();
    for (i, &size) in SIZES.iter().enumerate() {
        let b = StreamBinding {
            stream_id: i as u64 + 1,
            execution_gen: 1,
            class: CLASS_RAW,
            window: size,
        };
        let mut wr = Writer::new(&mut ps, b, Some(&Crc32c));
        let mut lat = Vec::with_capacity(windows as usize);
        for w in 0..windows {
            let start = Instant::now();
            wr.send(&payload[..size as usize], w + 1 == windows)
                .map_err(|e| format!("send: {e:?}"))?;
            let mut ack = [0u8; 4];
            let (n, _) = recv(&c, &mut ack[..], RecvFlags::empty())?;
            if n != 4 || u32::from_le_bytes(ack) != w {
                return Err(format!("NO_DATA: ack {w} missing or out of order").into());
            }
            lat.push(start.elapsed());
        }
        lat.sort();
        let pct = |p: usize| lat[(lat.len() - 1) * p / 100].as_secs_f64() * 1e6;
        rep.cases.push(format!(
            "{{\"side\":\"client\",\"window\":{size},\"windows\":{windows},\"latency_us_p50\":{:.1},\
             \"latency_us_p99\":{:.1},\"user_copies_per_byte\":1,\"kernel_copies_per_byte\":\"2 (counted, not measured)\"}}",
            pct(50),
            pct(99)
        ));
    }
    // Present the same token again on a new payload connection: it must be refused.
    let mut again = UnixStream::from(dial(&dir.join("payload.sock"), SocketType::STREAM)?);
    again.write_all(&bind_frame(&t))?;
    again.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut answer = [0u8; 7];
    rep.reuse_refused = again.read_exact(&mut answer).is_ok() && &answer == b"REFUSED";
    Ok(rep)
}

/// A wrong-uid peer (card run): one control connection, which the server must refuse. `Ok(true)` when it answered
/// `REFUSED`, `Ok(false)` when it handed this peer a session token (the peer check let a wrong uid in).
fn client_expect_refused(dir: &Path) -> R<bool> {
    let fd = dial(&dir.join("control.sock"), SocketType::SEQPACKET)?;
    let mut answer = [0u8; 32];
    let (n, _) = recv(&fd, &mut answer[..], RecvFlags::empty())?;
    match n {
        7 if &answer[..7] == b"REFUSED" => Ok(true),
        32 => Ok(false),
        _ => Err(
            format!("NO_DATA: control answer of {n} bytes is neither REFUSED nor a token").into(),
        ),
    }
}

fn selftest(dir: &Path, windows: u32) -> R<Vec<String>> {
    let uid = private_dir(dir)?;
    let d = dir.to_path_buf();
    let server =
        std::thread::spawn(move || serve(&d, uid, windows, 1, false).map_err(|e| e.to_string()));
    // The listeners exist before the client dials (harness health: bounded wait).
    let deadline = Instant::now() + Duration::from_secs(10);
    while !(dir.join("control.sock").exists() && dir.join("payload.sock").exists()) {
        if Instant::now() > deadline {
            return Err("NO_DATA: listeners did not appear".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let c = client(dir, windows, 3)?;
    let s = server
        .join()
        .map_err(|_| "NO_DATA: server thread panicked")??;
    let mut out = s.cases;
    out.extend(c.cases);
    // Harness health after the run: the F60 pair and the single-use token both observed.
    let healthy = s.refused_unexpected_uid == 1
        && c.refused_before_accept == 1
        && s.refused_token_reuse == 1
        && c.reuse_refused
        && s.refused_payload_peer == 0;
    out.push(format!(
        "{{\"summary\":true,\"label\":\"harness-health-only\",\"peer_refusal\":\"simulated-same-uid\",\
         \"refused_unexpected_uid\":{},\"accepted_expected_uid\":1,\"token_reuse_refused\":{},\"healthy\":{healthy}}}",
        s.refused_unexpected_uid, c.reuse_refused
    ));
    if !healthy {
        return Err("NO_DATA: harness health failed after the run".into());
    }
    Ok(out)
}

/// The server's summary line. With `--shared-dir` (two uids) the F60 pair is real: `peer_refusal` is `distinct-uid`
/// only when a refused uid differs from the accepted one, which is the expected uid.
fn server_summary(s: &ServerReport, server_uid: u32, expect: u32, shared: bool) -> String {
    let distinct = s.accepted_uid == Some(expect) && s.refused_uids.iter().any(|&u| u != expect);
    let refusal = match (shared, distinct) {
        (true, true) => "distinct-uid",
        (true, false) => "not-observed",
        (false, _) => "none",
    };
    let uids: Vec<String> = s.refused_uids.iter().map(u32::to_string).collect();
    let accepted = s.accepted_uid.map_or("null".to_owned(), |u| u.to_string());
    format!(
        "{{\"summary\":true,\"side\":\"server\",\"server_uid\":{server_uid},\"expect_uid\":{expect},\"shared_dir\":{shared},\
         \"refused_unexpected_uid\":{},\"refused_uids\":[{}],\"accepted_uid\":{accepted},\"peer_refusal\":\"{refusal}\",\
         \"token_reuse_refused\":{}}}",
        s.refused_unexpected_uid,
        uids.join(","),
        s.refused_token_reuse
    )
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn default_dir() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join(format!("nvstx-ipc-probe-{}", std::process::id()))
}

fn run(args: &[String]) -> R<Vec<String>> {
    let windows: u32 = arg(args, "--windows")
        .map(|w| w.parse())
        .transpose()?
        .unwrap_or(32)
        .max(1);
    let dir = arg(args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_dir);
    match args.get(1).map(String::as_str) {
        Some("selftest") => {
            let r = selftest(&dir, windows);
            let _ = fs::remove_dir_all(&dir);
            r
        }
        Some("server") => {
            let expect: u32 = arg(args, "--expect-uid")
                .ok_or("server needs --expect-uid")?
                .parse()?;
            let shared = args.iter().any(|a| a == "--shared-dir");
            let own = probe_dir(&dir, shared)?;
            let s = serve(&dir, expect, windows, 0, shared)?;
            let summary = server_summary(&s, own, expect, shared);
            let mut out = s.cases;
            out.push(summary);
            Ok(out)
        }
        Some("client") if args.iter().any(|a| a == "--expect-refused") => {
            let uid = own_uid()?;
            let refused = client_expect_refused(&dir)?;
            let line = format!(
                "{{\"summary\":true,\"side\":\"client\",\"role\":\"wrong-uid\",\"uid\":{uid},\"refused\":{refused}}}"
            );
            if !refused {
                // a product result, never NO DATA: the peer check let a wrong uid in
                return Err(format!("FAIL: the server accepted uid {uid}: {line}").into());
            }
            Ok(vec![line])
        }
        Some("client") => {
            let c = client(&dir, windows, 1)?;
            let mut out = c.cases;
            out.push(format!(
                "{{\"summary\":true,\"side\":\"client\",\"token_reuse_refused\":{}}}",
                c.reuse_refused
            ));
            Ok(out)
        }
        _ => Err(
            "usage: ipc-probe selftest|server|client [--dir D] [--windows N] [--expect-uid U] [--shared-dir] \
             [--expect-refused]"
                .into(),
        ),
    }
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut out = std::io::stdout().lock();
    match run(&args) {
        Ok(lines) => {
            for l in lines {
                let _ = writeln!(out, "{l}");
            }
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            let msg = e.to_string();
            let _ = writeln!(std::io::stderr(), "ipc-probe: {msg}");
            // A harness failure is NO DATA (exit 3), never a measurement.
            std::process::ExitCode::from(if msg.starts_with("NO_DATA") { 3 } else { 1 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_reports_every_case_the_f60_pair_and_single_use_token() {
        let dir = std::env::temp_dir().join(format!("nvstx-ipc-probe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let out = selftest(&dir, 4).unwrap();
        let _ = fs::remove_dir_all(&dir);
        // Three sizes on each side plus the summary.
        assert_eq!(out.len(), 7, "{out:#?}");
        for size in SIZES {
            assert!(
                out.iter().any(|l| l.contains("\"side\":\"server\"")
                    && l.contains(&format!("\"window\":{size},")))
            );
            assert!(
                out.iter().any(|l| l.contains("\"side\":\"client\"")
                    && l.contains(&format!("\"window\":{size},")))
            );
        }
        let summary = out.last().unwrap();
        assert!(summary.contains("\"refused_unexpected_uid\":1"));
        assert!(summary.contains("\"accepted_expected_uid\":1"));
        assert!(summary.contains("\"token_reuse_refused\":true"));
        assert!(summary.contains("\"label\":\"harness-health-only\""));
    }

    #[test]
    fn shared_dir_is_0711_and_its_sockets_0666_so_only_the_peer_check_decides() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-ipc-probe-shared-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(probe_dir(&dir, true).unwrap(), own_uid().unwrap());
        let (_c, _p) = listeners(&dir, true).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o711);
        assert_eq!(mode(&dir.join("control.sock")), 0o666);
        assert_eq!(mode(&dir.join("payload.sock")), 0o666);
        let _ = fs::remove_dir_all(&dir);
        // without --shared-dir nothing changes: 0700 stays required
        let dir2 =
            std::env::temp_dir().join(format!("nvstx-ipc-probe-priv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir2);
        probe_dir(&dir2, false).unwrap();
        assert_eq!(mode(&dir2), 0o700);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn a_refused_peer_sees_refused_then_the_expected_peer_runs_and_same_uid_is_never_called_distinct()
     {
        let dir =
            std::env::temp_dir().join(format!("nvstx-ipc-probe-refuse-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let uid = probe_dir(&dir, true).unwrap();
        let d = dir.clone();
        // the first peer is checked against another uid (the wrong peer, simulated), the second against ours
        let server =
            std::thread::spawn(move || serve(&d, uid, 2, 1, true).map_err(|e| e.to_string()));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !(dir.join("control.sock").exists() && dir.join("payload.sock").exists()) {
            assert!(Instant::now() < deadline, "listeners did not appear");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            client_expect_refused(&dir).unwrap(),
            "the wrong peer must read REFUSED"
        );
        let c = client(&dir, 2, 1).unwrap();
        assert!(c.reuse_refused);
        let s = server.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(s.refused_uids, vec![uid]);
        assert_eq!(s.accepted_uid, Some(uid));
        let line = server_summary(&s, uid, uid, true);
        // one uid on both sides: the summary must not claim a distinct-uid refusal
        assert!(line.contains("\"peer_refusal\":\"not-observed\""), "{line}");
        assert!(line.contains("\"refused_unexpected_uid\":1"), "{line}");
        // a distinct refused uid with the expected one accepted is the card run's F60 pair
        let mut two = s;
        two.refused_uids = vec![uid.wrapping_add(7)];
        assert!(server_summary(&two, uid, uid, true).contains("\"peer_refusal\":\"distinct-uid\""));
    }

    #[test]
    fn a_shared_directory_is_no_data() {
        let dir = std::env::temp_dir().join(format!("nvstx-ipc-probe-open-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let e = private_dir(&dir).unwrap_err().to_string();
        let _ = fs::remove_dir_all(&dir);
        assert!(e.starts_with("NO_DATA"), "{e}");
    }
}
