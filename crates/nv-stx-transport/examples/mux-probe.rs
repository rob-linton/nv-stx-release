//! D36 / WP-D0-16 plan §3.6 probe (test tooling, `artifact_kind = "example"`, never packaged; SEAM-01 INV-WS-50):
//! does one same-node local IPC payload channel cap throughput when many streams share it?
//!
//! SEAM-08 §3.1 has one session per (initiator, acceptor, transport) pair, and SEAM-09 §3.13 / OD-TR-04 one
//! `SOCK_STREAM` payload channel per (session, namespace). With one namespace, every stream between one lb and one
//! storage instance shares one socket. This probe moves N concurrent streams between two processes (the parent as
//! the lb-side sender, a child as the storage-side receiver) in two modes:
//! - `shared`: one payload socket; N producer threads hand windows to one writer thread (header + payload by
//!   `writev`); one reader thread on the receiver demultiplexes by `stream_id` into N consumer threads;
//! - `split`: N payload sockets, one per stream, each with its own writer and reader.
//!
//! Windows carry the SEAM-09 window header v1 (`window::WindowHeader`). Credits are receiver-released: each stream may
//! have at most `credits` windows outstanding, and the receiver returns one per consumed window on a SEQPACKET control
//! socket (probe-local framing: `R`, stream u32, seq u32). The receiver checks every window's header, its stamp
//! (stream and seq in the first 16 payload bytes), sequence and offset contiguity, and that no stream exceeds its
//! credits. The consumer does no product work (no hashing): this measures the channel, not storage.
//!
//! Output: one JSON line per case (mode, streams, window, credits, bytes, seconds, GB/s, CPU seconds per GB on each
//! side, receiver errors). Off a qualified bed the numbers are harness health only; the bed owner labels the record.
//!
//! Usage:
//! - `mux-probe run --outbox DIR [--quick]`: the sweep, at most about 4.5 minutes of wall time; writes
//!   `DIR/mux-probe.jsonl` and puts its socket directories under `DIR`, nowhere else;
//! - `mux-probe selftest`: a small sweep plus the falsification case, to stdout;
//! - `mux-probe child <dir> <mode> <streams> <window> <credits> <windows> <corrupt>`: the receiver role.
//!
//! Exit 0 on success, 3 on NO DATA (the harness was unhealthy or a check failed), 1 on a usage error.

use std::error::Error;
use std::fs;
use std::io::{IoSlice, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Instant;

use nv_stx_transport::window::{END_OF_STREAM, HEADER_LEN, WindowHeader};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketType, accept, bind, connect, listen,
    recv, send, socket,
};

type R<T> = Result<T, Box<dyn Error + Send + Sync>>;

const CLASS_RAW: u16 = 0x0401;
const EXEC_GEN: u64 = 1;
/// Stop scheduling new cases after this many seconds, so a run stays inside about 4.5 minutes (bed budget 5 min).
const RUN_BUDGET_S: f64 = 240.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Shared,
    Split,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Shared => "shared",
            Mode::Split => "split",
        }
    }
    fn parse(s: &str) -> R<Self> {
        match s {
            "shared" => Ok(Mode::Shared),
            "split" => Ok(Mode::Split),
            _ => Err(format!("unknown mode {s}").into()),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Params {
    mode: Mode,
    streams: u32,
    window: u32,
    credits: u32,
    /// Windows per stream.
    windows: u32,
    /// Falsification: the sender mis-stamps stream 0's window 1 (shared mode), which the receiver must detect.
    corrupt: bool,
}

impl Params {
    fn sockets(self) -> u32 {
        match self.mode {
            Mode::Shared => 1,
            Mode::Split => self.streams,
        }
    }
    fn total_bytes(self) -> u64 {
        u64::from(self.streams) * u64::from(self.windows) * u64::from(self.window)
    }
}

fn listener(path: &Path, ty: SocketType, backlog: i32) -> R<OwnedFd> {
    let fd = socket(AddressFamily::UNIX, ty, None)?;
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    listen(&fd, backlog)?;
    Ok(fd)
}

fn dial(path: &Path, ty: SocketType) -> R<OwnedFd> {
    let fd = socket(AddressFamily::UNIX, ty, None)?;
    connect(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(fd)
}

fn header(p: Params, stream: u32, seq: u32) -> [u8; HEADER_LEN] {
    let last = seq + 1 == p.windows;
    WindowHeader {
        flags: if last { END_OF_STREAM } else { 0 },
        stream_id: u64::from(stream),
        execution_gen: EXEC_GEN,
        window_seq: seq,
        class: CLASS_RAW,
        logical_offset: u64::from(seq) * u64::from(p.window),
        payload_len: p.window,
        crc32c: 0,
    }
    .encode()
}

/// The first 16 payload bytes: stream and seq, so a demultiplexing error is visible in the payload itself.
fn stamp(buf: &mut [u8], stream: u32, seq: u32) {
    buf[..8].copy_from_slice(&u64::from(stream).to_le_bytes());
    buf[8..16].copy_from_slice(&u64::from(seq).to_le_bytes());
}

fn read_stamp(buf: &[u8]) -> (u64, u64) {
    let mut a = [0u8; 8];
    let mut b = [0u8; 8];
    a.copy_from_slice(&buf[..8]);
    b.copy_from_slice(&buf[8..16]);
    (u64::from_le_bytes(a), u64::from_le_bytes(b))
}

/// `write_all` over two slices with `writev` (std `write_vectored`), so the header needs no copy into the payload.
fn write_frame(s: &mut UnixStream, hdr: &[u8], payload: &[u8]) -> R<()> {
    let mut bufs = [IoSlice::new(hdr), IoSlice::new(payload)];
    let mut slices = &mut bufs[..];
    while !slices.is_empty() {
        let n = s.write_vectored(slices)?;
        if n == 0 {
            return Err("payload socket closed while writing".into());
        }
        IoSlice::advance_slices(&mut slices, n);
    }
    Ok(())
}

/// User plus system CPU seconds of this process, from `/proc/self/stat` fields 14 and 15.
fn cpu_seconds() -> R<f64> {
    let stat = fs::read_to_string("/proc/self/stat")?;
    let after = stat.rsplit_once(')').ok_or("bad /proc/self/stat")?.1;
    let f: Vec<&str> = after.split_whitespace().collect();
    // `after` starts at field 3 (state), so fields 14 and 15 are at indices 11 and 12.
    let ticks: u64 = f.get(11).ok_or("short stat")?.parse::<u64>()?
        + f.get(12).ok_or("short stat")?.parse::<u64>()?;
    Ok(ticks as f64 / rustix::param::clock_ticks_per_second() as f64)
}

fn release(ctl: &OwnedFd, stream: u32, seq: u32) -> R<()> {
    let mut m = [0u8; 9];
    m[0] = b'R';
    m[1..5].copy_from_slice(&stream.to_le_bytes());
    m[5..9].copy_from_slice(&seq.to_le_bytes());
    send(ctl, &m, SendFlags::empty())?;
    Ok(())
}

// ---------------------------------------------------------------- receiver (child)

/// Per-stream receive check: header, stamp, sequence and offset contiguity. Returns the number of errors found.
struct StreamCheck {
    next_seq: u32,
    errors: u64,
}

impl StreamCheck {
    fn check(&mut self, p: Params, stream: u32, h: &WindowHeader, payload: &[u8]) -> u64 {
        let mut e = 0;
        let (ss, sq) = read_stamp(payload);
        if h.window_seq != self.next_seq
            || h.logical_offset != u64::from(self.next_seq) * u64::from(p.window)
            || h.execution_gen != EXEC_GEN
            || ss != u64::from(stream)
            || sq != u64::from(h.window_seq)
        {
            e += 1;
        }
        self.next_seq = h.window_seq.wrapping_add(1);
        self.errors += e;
        e
    }
}

struct RecvSummary {
    bytes: u64,
    windows: u64,
    errors: u64,
}

/// The next window header, or `None` at a clean end of stream.
fn read_header(s: &mut UnixStream, p: Params) -> R<Option<WindowHeader>> {
    let mut hb = [0u8; HEADER_LEN];
    match s.read_exact(&mut hb) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let h = WindowHeader::decode(&hb, p.window).map_err(|e| format!("header refused: {e:?}"))?;
    Ok(Some(h))
}

fn read_window(s: &mut UnixStream, p: Params, buf: &mut [u8]) -> R<Option<WindowHeader>> {
    let Some(h) = read_header(s, p)? else {
        return Ok(None);
    };
    s.read_exact(&mut buf[..h.payload_len as usize])?;
    Ok(Some(h))
}

fn receive_split(p: Params, ctl: Arc<OwnedFd>, socks: Vec<UnixStream>) -> R<RecvSummary> {
    let mut handles = Vec::new();
    for (i, mut s) in socks.into_iter().enumerate() {
        let ctl = Arc::clone(&ctl);
        handles.push(thread::spawn(move || -> R<(u64, u64, u64)> {
            let stream = u32::try_from(i)?;
            let mut buf = vec![0u8; p.window as usize];
            let mut chk = StreamCheck {
                next_seq: 0,
                errors: 0,
            };
            let (mut bytes, mut windows) = (0u64, 0u64);
            while let Some(h) = read_window(&mut s, p, &mut buf)? {
                if h.stream_id != u64::from(stream) {
                    chk.errors += 1;
                }
                chk.check(p, stream, &h, &buf[..h.payload_len as usize]);
                bytes += u64::from(h.payload_len);
                windows += 1;
                release(&ctl, stream, h.window_seq)?;
            }
            Ok((bytes, windows, chk.errors))
        }));
    }
    let mut sum = RecvSummary {
        bytes: 0,
        windows: 0,
        errors: 0,
    };
    for h in handles {
        let (b, w, e) = h.join().map_err(|_| "receiver thread panicked")??;
        sum.bytes += b;
        sum.windows += w;
        sum.errors += e;
    }
    Ok(sum)
}

fn receive_shared(p: Params, ctl: Arc<OwnedFd>, mut sock: UnixStream) -> R<RecvSummary> {
    let n = p.streams as usize;
    // The receive pool holds exactly the windows the credits allow: an empty pool means a stream ran past its credits.
    let (pool_tx, pool_rx) = mpsc::channel::<Vec<u8>>();
    for _ in 0..(n * p.credits as usize) {
        pool_tx.send(vec![0u8; p.window as usize])?;
    }
    let mut to_consumer = Vec::with_capacity(n);
    let mut consumers = Vec::with_capacity(n);
    for i in 0..n {
        let (tx, rx) = mpsc::channel::<(WindowHeader, Vec<u8>)>();
        to_consumer.push(tx);
        let ctl = Arc::clone(&ctl);
        let pool_tx = pool_tx.clone();
        consumers.push(thread::spawn(move || -> R<(u64, u64, u64)> {
            let stream = u32::try_from(i)?;
            let mut chk = StreamCheck {
                next_seq: 0,
                errors: 0,
            };
            let (mut bytes, mut windows) = (0u64, 0u64);
            for (h, buf) in rx {
                chk.check(p, stream, &h, &buf[..h.payload_len as usize]);
                bytes += u64::from(h.payload_len);
                windows += 1;
                let seq = h.window_seq;
                pool_tx.send(buf)?;
                release(&ctl, stream, seq)?;
            }
            Ok((bytes, windows, chk.errors))
        }));
    }
    drop(pool_tx);
    let mut over_credit = 0u64;
    loop {
        // Header first: only a window that has actually arrived needs a buffer. Consumers return a buffer before
        // they release its credit, so a window arriving while the pool is empty means the sender broke the bound.
        let Some(h) = read_header(&mut sock, p)? else {
            break;
        };
        let mut buf = match pool_rx.try_recv() {
            Ok(b) => b,
            Err(_) => {
                over_credit += 1;
                pool_rx.recv()?
            }
        };
        sock.read_exact(&mut buf[..h.payload_len as usize])?;
        let idx = usize::try_from(h.stream_id)?;
        let tx = to_consumer
            .get(idx)
            .ok_or("stream_id outside the negotiated streams")?;
        tx.send((h, buf))?;
    }
    drop(to_consumer);
    let mut sum = RecvSummary {
        bytes: 0,
        windows: 0,
        errors: over_credit,
    };
    for h in consumers {
        let (b, w, e) = h.join().map_err(|_| "consumer thread panicked")??;
        sum.bytes += b;
        sum.windows += w;
        sum.errors += e;
    }
    Ok(sum)
}

/// The receiver role: dial the parent, receive, print one summary line.
fn child(args: &[String]) -> R<()> {
    if args.len() != 7 {
        return Err("child needs 7 arguments".into());
    }
    let dir = PathBuf::from(&args[0]);
    let p = Params {
        mode: Mode::parse(&args[1])?,
        streams: args[2].parse()?,
        window: args[3].parse()?,
        credits: args[4].parse()?,
        windows: args[5].parse()?,
        corrupt: args[6] == "1",
    };
    let ctl = Arc::new(dial(&dir.join("ctl.sock"), SocketType::SEQPACKET)?);
    let mut socks = Vec::new();
    for _ in 0..p.sockets() {
        socks.push(UnixStream::from(dial(
            &dir.join("pay.sock"),
            SocketType::STREAM,
        )?));
    }
    let cpu0 = cpu_seconds()?;
    let sum = match p.mode {
        Mode::Split => receive_split(p, Arc::clone(&ctl), socks)?,
        Mode::Shared => {
            let s = socks.pop().ok_or("no payload socket")?;
            receive_shared(p, Arc::clone(&ctl), s)?
        }
    };
    let cpu = cpu_seconds()? - cpu0;
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "{{\"bytes\":{},\"windows\":{},\"errors\":{},\"cpu_s\":{cpu:.4}}}",
        sum.bytes, sum.windows, sum.errors
    )?;
    Ok(())
}

// ---------------------------------------------------------------- sender (parent)

#[cfg(not(test))]
fn child_command(a: &[String]) -> R<Command> {
    let mut c = Command::new(std::env::current_exe()?);
    c.arg("child").args(a);
    Ok(c)
}

/// Under `cargo test` the binary is the test harness: it re-runs itself for one ignored entry test, which reads the
/// arguments from the environment. Still a real separate process.
#[cfg(test)]
fn child_command(a: &[String]) -> R<Command> {
    let mut c = Command::new(std::env::current_exe()?);
    c.args(["--exact", "tests::child_entry", "--ignored", "--quiet"])
        .env("NVSTX_MUX_CHILD", a.join(" "));
    Ok(c)
}

fn spawn(dir: &Path, p: Params) -> R<(OwnedFd, Vec<UnixStream>, Child)> {
    let ctl_l = listener(&dir.join("ctl.sock"), SocketType::SEQPACKET, 4)?;
    let backlog = i32::try_from(p.sockets().max(4))?;
    let pay_l = listener(&dir.join("pay.sock"), SocketType::STREAM, backlog)?;
    let child = child_command(&[
        dir.display().to_string(),
        p.mode.name().to_string(),
        p.streams.to_string(),
        p.window.to_string(),
        p.credits.to_string(),
        p.windows.to_string(),
        if p.corrupt { "1" } else { "0" }.to_string(),
    ])?
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .spawn()?;
    let ctl = accept(&ctl_l)?;
    let mut socks = Vec::new();
    for _ in 0..p.sockets() {
        socks.push(UnixStream::from(accept(&pay_l)?));
    }
    Ok((ctl, socks, child))
}

/// Per-stream credit token senders (for the control reader) and receivers (for the producers).
type Credits = (Vec<mpsc::Sender<()>>, Vec<mpsc::Receiver<()>>);

/// Credit tokens per stream: `credits` at the start, one more per release the receiver sends.
fn credit_channels(p: Params) -> R<Credits> {
    let mut txs = Vec::new();
    let mut rxs = Vec::new();
    for _ in 0..p.streams {
        let (tx, rx) = mpsc::channel();
        for _ in 0..p.credits {
            tx.send(())?;
        }
        txs.push(tx);
        rxs.push(rx);
    }
    Ok((txs, rxs))
}

/// The control reader: return a credit to the stream on each release until every window is released.
fn control_thread(
    ctl: OwnedFd,
    p: Params,
    txs: Vec<mpsc::Sender<()>>,
) -> thread::JoinHandle<R<u64>> {
    thread::spawn(move || -> R<u64> {
        let expected = u64::from(p.streams) * u64::from(p.windows);
        let mut seen = 0u64;
        let mut m = [0u8; 9];
        while seen < expected {
            let (n, _) = recv(&ctl, &mut m[..], RecvFlags::empty())?;
            if n == 0 {
                return Err("receiver closed control before releasing every window".into());
            }
            if n != 9 || m[0] != b'R' {
                return Err("bad control frame".into());
            }
            let stream = u32::from_le_bytes([m[1], m[2], m[3], m[4]]) as usize;
            let tx = txs.get(stream).ok_or("release for an unknown stream")?;
            // A stream that already finished has dropped its receiver; its last releases need no credit.
            let _ = tx.send(());
            seen += 1;
        }
        Ok(seen)
    })
}

fn send_split(p: Params, socks: Vec<UnixStream>, rxs: Vec<mpsc::Receiver<()>>) -> R<()> {
    let mut handles = Vec::new();
    for (i, (mut s, rx)) in socks.into_iter().zip(rxs).enumerate() {
        handles.push(thread::spawn(move || -> R<()> {
            let stream = u32::try_from(i)?;
            let mut buf = vec![0u8; p.window as usize];
            for seq in 0..p.windows {
                rx.recv()?;
                stamp(&mut buf, stream, seq);
                write_frame(&mut s, &header(p, stream, seq), &buf)?;
            }
            Ok(())
        }));
    }
    for h in handles {
        h.join().map_err(|_| "sender thread panicked")??;
    }
    Ok(())
}

fn send_shared(p: Params, mut sock: UnixStream, rxs: Vec<mpsc::Receiver<()>>) -> R<()> {
    // Each producer owns `credits` buffers; the writer returns a buffer once its bytes are in the socket.
    let (wtx, wrx) = mpsc::channel::<(u32, u32, Vec<u8>)>();
    let mut free_txs = Vec::new();
    let mut producers = Vec::new();
    for (i, rx) in rxs.into_iter().enumerate() {
        let (ftx, frx) = mpsc::channel::<Vec<u8>>();
        for _ in 0..p.credits {
            ftx.send(vec![0u8; p.window as usize])?;
        }
        free_txs.push(ftx);
        let wtx = wtx.clone();
        producers.push(thread::spawn(move || -> R<()> {
            let stream = u32::try_from(i)?;
            for seq in 0..p.windows {
                rx.recv()?;
                let mut buf = frx.recv()?;
                // The falsification case: stream 0's window 1 carries stream 1's stamp.
                let st = if p.corrupt && stream == 0 && seq == 1 {
                    1
                } else {
                    stream
                };
                stamp(&mut buf, st, seq);
                wtx.send((stream, seq, buf))?;
            }
            Ok(())
        }));
    }
    drop(wtx);
    let writer = thread::spawn(move || -> R<()> {
        for (stream, seq, buf) in wrx {
            write_frame(&mut sock, &header(p, stream, seq), &buf)?;
            let tx = free_txs.get(stream as usize).ok_or("unknown stream")?;
            // A finished producer has dropped its free list; the buffer is simply dropped.
            let _ = tx.send(buf);
        }
        Ok(())
    });
    for h in producers {
        h.join().map_err(|_| "producer thread panicked")??;
    }
    writer.join().map_err(|_| "writer thread panicked")??;
    Ok(())
}

/// One case, end to end: start, send every window, wait for every release, collect the receiver's summary.
fn run_case(base: &Path, p: Params) -> R<String> {
    let dir = base.join(format!(
        "sock-{}-{}-{}-{}",
        std::process::id(),
        p.mode.name(),
        p.streams,
        p.window
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let result = run_case_in(&dir, p);
    let _ = fs::remove_dir_all(&dir);
    result
}

fn run_case_in(dir: &Path, p: Params) -> R<String> {
    let (ctl, socks, mut ch) = spawn(dir, p)?;
    let (txs, rxs) = credit_channels(p)?;
    let cpu0 = cpu_seconds()?;
    let t0 = Instant::now();
    let ctl_h = control_thread(ctl, p, txs);
    let sent = match p.mode {
        Mode::Split => send_split(p, socks, rxs),
        Mode::Shared => {
            let mut socks = socks;
            let s = socks.pop().ok_or("no payload socket")?;
            send_shared(p, s, rxs)
        }
    };
    let released = ctl_h.join().map_err(|_| "control thread panicked")?;
    let secs = t0.elapsed().as_secs_f64();
    let cpu_send = cpu_seconds()? - cpu0;
    let mut child_out = String::new();
    if let Some(mut o) = ch.stdout.take() {
        o.read_to_string(&mut child_out)?;
    }
    let status = ch.wait()?;
    sent?;
    let released = released?;
    if !status.success() {
        return Err(format!("NO_DATA: receiver exited {status}").into());
    }
    let field = |k: &str| -> R<f64> {
        let at = child_out
            .find(&format!("\"{k}\":"))
            .ok_or("receiver summary missing")?
            + k.len()
            + 3;
        Ok(child_out[at..]
            .split(|c: char| c != '.' && !c.is_ascii_digit())
            .next()
            .ok_or("bad summary")?
            .parse()?)
    };
    let (rbytes, rerrors, rcpu) = (field("bytes")?, field("errors")?, field("cpu_s")?);
    let bytes = p.total_bytes();
    if released != u64::from(p.streams) * u64::from(p.windows) || rbytes as u64 != bytes {
        return Err(
            format!("NO_DATA: bytes sent {bytes}, received {rbytes}, releases {released}").into(),
        );
    }
    let gb = bytes as f64 / 1e9;
    Ok(format!(
        "{{\"case\":\"mux\",\"mode\":\"{}\",\"streams\":{},\"window\":{},\"credits\":{},\"bytes\":{bytes},\
         \"seconds\":{secs:.4},\"gb_per_s\":{:.3},\"sender_cpu_s_per_gb\":{:.4},\"receiver_cpu_s_per_gb\":{:.4},\
         \"receiver_errors\":{rerrors},\"corrupt\":{}}}",
        p.mode.name(),
        p.streams,
        p.window,
        p.credits,
        gb / secs.max(1e-9),
        cpu_send / gb,
        rcpu / gb,
        p.corrupt
    ))
}

fn windows_for(total: u64, streams: u32, window: u32) -> u32 {
    let w = total / (u64::from(streams) * u64::from(window));
    u32::try_from(w.max(8)).unwrap_or(u32::MAX)
}

/// The harness-health case: one stream, a few small windows, both modes. Any failure is NO DATA.
fn health(base: &Path, when: &str) -> R<String> {
    for mode in [Mode::Shared, Mode::Split] {
        let p = Params {
            mode,
            streams: 1,
            window: 64 << 10,
            credits: 2,
            windows: 4,
            corrupt: false,
        };
        let line = run_case(base, p).map_err(|e| format!("NO_DATA: health {when}: {e}"))?;
        if !line.contains("\"receiver_errors\":0,") {
            return Err(format!("NO_DATA: health {when}: {line}").into());
        }
    }
    Ok(format!(
        "{{\"health\":\"{when}\",\"healthy\":true,\"arch\":\"{}\",\"cpus\":{}}}",
        std::env::consts::ARCH,
        thread::available_parallelism().map_or(0, |n| n.get())
    ))
}

/// The falsification pair: a mis-stamped window must be counted, and the same case without it must count none.
fn falsification(base: &Path) -> R<Vec<String>> {
    let mut p = Params {
        mode: Mode::Shared,
        streams: 2,
        window: 64 << 10,
        credits: 2,
        windows: 4,
        corrupt: true,
    };
    let bad = run_case(base, p)?;
    p.corrupt = false;
    let good = run_case(base, p)?;
    if !bad.contains("\"receiver_errors\":1,") || !good.contains("\"receiver_errors\":0,") {
        return Err(format!("NO_DATA: falsification did not separate: {bad} / {good}").into());
    }
    Ok(vec![bad, good])
}

fn sweep(base: &Path, quick: bool, out: &mut Vec<String>) -> R<()> {
    let (total, reps, streams, windows_sz): (u64, u32, &[u32], &[u32]) = if quick {
        (64 << 20, 1, &[1, 4], &[256 << 10])
    } else {
        (2 << 30, 3, &[1, 4, 16, 64], &[256 << 10, 1 << 20])
    };
    let t0 = Instant::now();
    for &window in windows_sz {
        for &n in streams {
            for mode in [Mode::Shared, Mode::Split] {
                for rep in 0..reps {
                    if t0.elapsed().as_secs_f64() > RUN_BUDGET_S {
                        out.push(format!(
                            "{{\"truncated\":true,\"at\":{{\"mode\":\"{}\",\"streams\":{n},\"window\":{window},\"rep\":{rep}}}}}",
                            mode.name()
                        ));
                        return Ok(());
                    }
                    let p = Params {
                        mode,
                        streams: n,
                        window,
                        credits: 4,
                        windows: windows_for(total, n, window),
                        corrupt: false,
                    };
                    let line = run_case(base, p)?;
                    if !line.contains("\"receiver_errors\":0,") {
                        return Err(format!("NO_DATA: receiver errors: {line}").into());
                    }
                    out.push(line);
                }
            }
        }
    }
    Ok(())
}

fn run(base: &Path, quick: bool) -> R<Vec<String>> {
    let meta = fs::metadata(base)?;
    if !meta.is_dir() || meta.permissions().mode() & 0o022 != 0 {
        return Err("NO_DATA: the outbox must be a directory writable only by its owner".into());
    }
    let mut out = vec![health(base, "pre")?];
    out.extend(falsification(base)?);
    sweep(base, quick, &mut out)?;
    out.push(health(base, "post")?);
    Ok(out)
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let quick = args.iter().any(|a| a == "--quick");
    let outbox = args
        .iter()
        .position(|a| a == "--outbox")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    let r = match (args.get(1).map(String::as_str), outbox) {
        (Some("child"), _) => child(&args[2..]).map(|()| Vec::new()),
        (Some("run"), Some(dir)) => run(&dir, quick).and_then(|lines| {
            let mut f = fs::File::create(dir.join("mux-probe.jsonl"))?;
            for l in &lines {
                writeln!(f, "{l}")?;
            }
            f.sync_all()?;
            Ok(lines)
        }),
        (Some("selftest"), _) => {
            let base = std::env::temp_dir().join(format!("nvstx-mux-probe-{}", std::process::id()));
            let r = fs::DirBuilder::new()
                .mode(0o700)
                .create(&base)
                .map_err(Into::into)
                .and_then(|()| run(&base, true));
            let _ = fs::remove_dir_all(&base);
            r
        }
        _ => Err("usage: mux-probe run --outbox DIR [--quick] | selftest | child ...".into()),
    };
    let mut out = std::io::stdout().lock();
    match r {
        Ok(lines) => {
            for l in lines {
                let _ = writeln!(out, "{l}");
            }
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            let msg = e.to_string();
            let _ = writeln!(std::io::stderr(), "mux-probe: {msg}");
            std::process::ExitCode::from(if msg.starts_with("NO_DATA") { 3 } else { 1 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The child process's entry point under `cargo test` (see `child_command`); does nothing when run directly.
    #[test]
    #[ignore = "entry point of the child process of the probe tests"]
    fn child_entry() {
        if let Ok(a) = std::env::var("NVSTX_MUX_CHILD") {
            let args: Vec<String> = a.split(' ').map(String::from).collect();
            child(&args).unwrap();
        }
    }

    fn base(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-mux-test-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
        d
    }

    // The quick run with real child processes: health before and after, the falsification pair, both modes.
    #[test]
    fn quick_run_with_real_child_processes() {
        let b = base("quick");
        let lines = run(&b, true).unwrap();
        let _ = fs::remove_dir_all(&b);
        let text = lines.join("\n");
        assert_eq!(text.matches("\"healthy\":true").count(), 2, "{text}");
        assert_eq!(text.matches("\"corrupt\":true").count(), 1, "{text}");
        for mode in ["shared", "split"] {
            let n = text
                .lines()
                .filter(|l| {
                    l.contains(&format!("\"mode\":\"{mode}\"")) && l.contains("\"corrupt\":false")
                })
                .count();
            assert!(n >= 2, "{mode}: {text}");
        }
    }

    // Can the check fail? A mis-stamped window is counted, and the clean twin counts none.
    #[test]
    fn a_misdemultiplexed_window_is_detected() {
        let b = base("falsify");
        let pair = falsification(&b).unwrap();
        let _ = fs::remove_dir_all(&b);
        assert!(pair[0].contains("\"receiver_errors\":1,"), "{}", pair[0]);
        assert!(pair[1].contains("\"receiver_errors\":0,"), "{}", pair[1]);
    }

    // The outbox rule: a group- or world-writable directory is refused as NO DATA before anything runs.
    #[test]
    fn a_shared_outbox_is_refused() {
        let b = base("perm");
        fs::set_permissions(&b, fs::Permissions::from_mode(0o777)).unwrap();
        let e = run(&b, true).unwrap_err().to_string();
        let _ = fs::remove_dir_all(&b);
        assert!(e.starts_with("NO_DATA"), "{e}");
    }

    #[test]
    fn stamp_round_trips() {
        let mut buf = vec![0u8; 64];
        stamp(&mut buf, 7, 9);
        assert_eq!(read_stamp(&buf), (7, 9));
    }
}
