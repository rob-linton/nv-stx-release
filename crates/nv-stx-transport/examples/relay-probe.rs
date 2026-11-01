//! WP-M0-13 task 2 probe (test tooling, `artifact_kind = "example"`, never packaged; SEAM-01 INV-WS-50): relay
//! window size and credits over the same-DPU local IPC channel (SEAM-09 §3.9 receiver-granted, sender-pushed).
//! The receiver grants windows on a SEQPACKET control socket (`G` + seq) and releases them (`R` + seq); the sender
//! posts windows on the STREAM payload channel (`local_ipc::channel`, window header v1). Control framing is
//! probe-local (design note S1). The peer runs as a child process, so the kill cases kill a real process.
//!
//! Cases: (a) throughput sweep over window x credits; (b) a receiver paced to about 10 % of the sender's rate, with
//! the sender's outstanding windows checked against the credits every time (bytes <= window x credits); (c1) the
//! receiver killed mid-stream, (c2) the sender killed mid-stream. In (c1)/(c2) the surviving side's slots
//! (`nv_stx_transport::state`, a model of the probe's own window buffers: phase 1 registers no device memory) leave
//! InFlight only by Completed or by Quarantined -> Fenced after the peer's exit is observed, and none is reallocated
//! before that. Off-card output is labelled `harness-health-only`.
//!
//! Usage: relay-probe selftest [--quick]; relay-probe child <sender|receiver> <dir> <window> <credits> <windows> <pace_us>

use std::error::Error;
use std::fs;
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nv_stx_transport::local_ipc::channel::{Reader, StreamBinding, Writer};
use nv_stx_transport::state::{Event, Slot, SlotState};
use nv_stx_transport::window::{DEFAULT_STALL_MS, GrantLedger, SenderWindows};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketType, accept, bind, connect, listen,
    recv, send, socket,
};

type R<T> = Result<T, Box<dyn Error>>;

const CLASS_RAW: u16 = 0x0401;

fn listener(path: &Path, ty: SocketType) -> R<OwnedFd> {
    let fd = socket(AddressFamily::UNIX, ty, None)?;
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    listen(&fd, 4)?;
    Ok(fd)
}

fn dial(path: &Path, ty: SocketType) -> R<OwnedFd> {
    let fd = socket(AddressFamily::UNIX, ty, None)?;
    connect(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(fd)
}

fn ctl_send(fd: impl AsFd, tag: u8, seq: u32) -> R<()> {
    let mut m = [0u8; 5];
    m[0] = tag;
    m[1..].copy_from_slice(&seq.to_le_bytes());
    send(fd, &m, SendFlags::empty())?;
    Ok(())
}

/// One control message, or `None` when the peer has gone (EOF).
fn ctl_recv(fd: impl AsFd) -> R<Option<(u8, u32)>> {
    let mut m = [0u8; 5];
    let (n, _) = recv(fd, &mut m[..], RecvFlags::empty())?;
    if n == 0 {
        return Ok(None);
    }
    if n != 5 {
        return Err("control frame of the wrong size".into());
    }
    Ok(Some((m[0], u32::from_le_bytes([m[1], m[2], m[3], m[4]]))))
}

#[derive(Clone, Copy)]
struct Params {
    window: u32,
    credits: u16,
    windows: u32,
    pace_us: u64,
}

fn binding(p: Params) -> StreamBinding {
    StreamBinding {
        stream_id: 1,
        execution_gen: 1,
        class: CLASS_RAW,
        window: p.window,
    }
}

/// Slots of one side, one per credit. A slot is (re)allocated only when it is Cleared.
struct Slots {
    slots: Vec<Slot>,
    reused_early: u32,
}

impl Slots {
    fn new(n: u16) -> Self {
        Self {
            slots: vec![Slot::new(); usize::from(n)],
            reused_early: 0,
        }
    }
    fn idx(&self, seq: u32) -> usize {
        seq as usize % self.slots.len()
    }
    /// A window goes into its slot: allocate (only from Cleared), expose, submit.
    fn start(&mut self, seq: u32) -> R<()> {
        let i = self.idx(seq);
        if !self.slots[i].is_reusable() {
            self.reused_early += 1;
            let st = self.slots[i].state();
            return Err(format!("slot for window {seq} reused while {st:?}").into());
        }
        for e in [Event::Allocate, Event::Expose, Event::Submit] {
            self.slots[i].apply(e).map_err(|e| format!("{e:?}"))?;
        }
        Ok(())
    }
    /// The window's completion was observed: free its slot through Clearing.
    fn complete(&mut self, seq: u32) -> R<()> {
        let i = self.idx(seq);
        for e in [
            Event::AllCompletionsObserved,
            Event::LastReferenceReleased,
            Event::Zeroed,
        ] {
            self.slots[i].apply(e).map_err(|e| format!("{e:?}"))?;
        }
        Ok(())
    }
    fn in_flight(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.state() == SlotState::InFlight)
            .count()
    }
    /// The peer died: every in-flight slot is quarantined (never completed by the death).
    fn peer_died(&mut self) -> u32 {
        let mut n = 0;
        for s in &mut self.slots {
            if s.state() == SlotState::InFlight && s.apply(Event::PeerDeath).is_ok() {
                n += 1;
            }
        }
        n
    }
    /// The peer's exit was observed (wait + EOF): quarantined slots are fenced and freed.
    fn exit_observed(&mut self) -> R<u32> {
        let mut n = 0;
        for s in &mut self.slots {
            if s.state() == SlotState::Quarantined {
                for e in [
                    Event::QualifiedFence,
                    Event::LastReferenceReleased,
                    Event::Zeroed,
                ] {
                    s.apply(e).map_err(|e| format!("{e:?}"))?;
                }
                n += 1;
            }
        }
        Ok(n)
    }
    fn all_cleared(&self) -> bool {
        self.slots.iter().all(Slot::is_reusable)
    }
}

/// The sender: writes only granted windows; counts the most windows it ever had outstanding.
fn run_sender(ctl: &OwnedFd, mut pay: UnixStream, p: Params, slots: &mut Slots) -> R<(u64, u32)> {
    let mut sw = SenderWindows::new(DEFAULT_STALL_MS).map_err(|e| format!("{e:?}"))?;
    let payload: Vec<u8> = (0..p.window).map(|i| (i % 251) as u8).collect();
    let mut wr = Writer::new(&mut pay, binding(p), None);
    let (mut sent, mut released, mut max_out) = (0u32, 0u32, 0u32);
    let mut waited_since = Instant::now();
    while released < p.windows {
        let waited = waited_since.elapsed().as_millis() as u64;
        match sw.take(waited).map_err(|e| format!("{e:?}"))? {
            Some(seq) if sent < p.windows => {
                slots.start(seq)?;
                wr.send(&payload, sent + 1 == p.windows)
                    .map_err(|e| format!("send: {e:?}"))?;
                sent += 1;
                max_out = max_out.max(slots.in_flight() as u32);
                waited_since = Instant::now();
                continue;
            }
            _ => {}
        }
        match ctl_recv(ctl)? {
            Some((b'G', seq)) => sw.granted(seq).map_err(|e| format!("{e:?}"))?,
            Some((b'R', seq)) => {
                slots.complete(seq)?;
                released += 1;
            }
            Some(_) => return Err("unknown control tag".into()),
            None => return Err("PEER_GONE".into()),
        }
    }
    Ok((u64::from(sent) * u64::from(p.window), max_out))
}

/// The receiver: grants up to its credits, reads a window only after it arrives, releases it after reading.
fn run_receiver(ctl: &OwnedFd, mut pay: UnixStream, p: Params, slots: &mut Slots) -> R<u32> {
    let mut ledger = GrantLedger::new(p.window, p.credits).map_err(|e| format!("{e:?}"))?;
    let mut rd = Reader::new(&mut pay, binding(p), None);
    let mut buf = vec![0u8; p.window as usize];
    let mut granted = 0u32;
    let grant = |ledger: &mut GrantLedger, slots: &mut Slots, granted: &mut u32| -> R<()> {
        while *granted < p.windows {
            match ledger.grant() {
                Ok(seq) => {
                    slots.start(seq)?;
                    ctl_send(ctl, b'G', seq)?;
                    *granted += 1;
                }
                Err(_) => break,
            }
        }
        Ok(())
    };
    grant(&mut ledger, slots, &mut granted)?;
    let mut done = 0u32;
    while done < p.windows {
        let got = match rd.recv(&mut buf) {
            Ok(g) => g,
            Err(_) => return Err("PEER_GONE".into()),
        };
        ledger
            .posted(got.window_seq, got.logical_offset, got.len as u32)
            .map_err(|e| format!("{e:?}"))?;
        if p.pace_us > 0 {
            std::thread::sleep(Duration::from_micros(p.pace_us));
        }
        ledger
            .released(got.window_seq)
            .map_err(|e| format!("{e:?}"))?;
        slots.complete(got.window_seq)?;
        ctl_send(ctl, b'R', got.window_seq)?;
        done += 1;
        grant(&mut ledger, slots, &mut granted)?;
    }
    Ok(done)
}

/// The parent's listeners and its spawned child (the other role).
fn spawn(dir: &Path, child_role: &str, p: Params) -> R<(OwnedFd, UnixStream, Child)> {
    let ctl_l = listener(&dir.join("ctl.sock"), SocketType::SEQPACKET)?;
    let pay_l = listener(&dir.join("pay.sock"), SocketType::STREAM)?;
    let child = child_command(&[
        child_role.to_string(),
        dir.display().to_string(),
        p.window.to_string(),
        p.credits.to_string(),
        p.windows.to_string(),
        p.pace_us.to_string(),
    ])?
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .spawn()?;
    let ctl = accept(&ctl_l)?;
    let pay = UnixStream::from(accept(&pay_l)?);
    Ok((ctl, pay, child))
}

/// The command that runs the other role as a separate process: this binary with `child ...`.
#[cfg(not(test))]
fn child_command(a: &[String]) -> R<Command> {
    let mut c = Command::new(std::env::current_exe()?);
    c.arg("child").args(a);
    Ok(c)
}

/// Under `cargo test` the binary is the test harness: it re-runs itself for one ignored entry test, which reads the
/// role from the environment. Still a real separate process, so the kill cases kill a real process.
#[cfg(test)]
fn child_command(a: &[String]) -> R<Command> {
    let mut c = Command::new(std::env::current_exe()?);
    c.args(["--exact", "tests::child_entry", "--ignored", "--quiet"])
        .env("NVSTX_RELAY_CHILD", a.join(" "));
    Ok(c)
}

/// The child role: `role dir window credits windows pace_us`.
fn child(args: &[String]) -> R<()> {
    if args.len() != 6 {
        return Err("child needs 6 arguments".into());
    }
    let (role, dir) = (args[0].as_str(), PathBuf::from(&args[1]));
    let p = Params {
        window: args[2].parse()?,
        credits: args[3].parse()?,
        windows: args[4].parse()?,
        pace_us: args[5].parse()?,
    };
    let ctl = dial(&dir.join("ctl.sock"), SocketType::SEQPACKET)?;
    let pay = UnixStream::from(dial(&dir.join("pay.sock"), SocketType::STREAM)?);
    let mut slots = Slots::new(p.credits);
    match role {
        "sender" => run_sender(&ctl, pay, p, &mut slots).map(|_| ()),
        "receiver" => run_receiver(&ctl, pay, p, &mut slots).map(|_| ()),
        _ => Err("unknown child role".into()),
    }
}

fn fresh_dir(tag: &str) -> R<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let d = base.join(format!("nvstx-relay-probe-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::DirBuilder::new().mode(0o700).create(&d)?;
    Ok(d)
}

/// Case (a)/(b): the parent sends, the child receives; returns MiB/s and the sender's peak outstanding windows.
fn stream_case(p: Params) -> R<(f64, u32)> {
    let dir = fresh_dir(&format!("w{}c{}p{}", p.window, p.credits, p.pace_us))?;
    let (ctl, pay, mut ch) = spawn(&dir, "receiver", p)?;
    let mut slots = Slots::new(p.credits);
    let start = Instant::now();
    let (bytes, max_out) = run_sender(&ctl, pay, p, &mut slots)?;
    let secs = start.elapsed().as_secs_f64();
    let status = ch.wait()?;
    let _ = fs::remove_dir_all(&dir);
    if !status.success() || !slots.all_cleared() || slots.reused_early != 0 {
        return Err(format!(
            "NO_DATA: child {status}, slots cleared {}",
            slots.all_cleared()
        )
        .into());
    }
    Ok((
        bytes as f64 / f64::from(1u32 << 20) / secs.max(1e-9),
        max_out,
    ))
}

/// Case (c1)/(c2): the parent plays `parent_role`, kills the child after `kill_after` windows, then checks its slots.
fn kill_case(parent_role: &str, p: Params, kill_after: u32) -> R<String> {
    let child_role = if parent_role == "sender" {
        "receiver"
    } else {
        "sender"
    };
    let dir = fresh_dir(&format!("kill-{parent_role}"))?;
    let (ctl, pay, mut ch) = spawn(&dir, child_role, p)?;
    let mut slots = Slots::new(p.credits);
    // Run with a bounded number of windows first, so the kill lands mid-stream: the peer keeps going (it was told
    // `p.windows`), and this side stops after `kill_after` and kills it.
    let partial = Params {
        windows: kill_after,
        ..p
    };
    let first = if parent_role == "sender" {
        run_sender_until(&ctl, &pay, partial, &mut slots)
    } else {
        run_receiver_until(&ctl, &pay, partial, &mut slots)
    };
    first?;
    let in_flight_at_kill = slots.in_flight();
    ch.kill()?;
    let quarantined = slots.peer_died();
    // Attempts the run itself made to reuse a slot early (must be none), counted before the deliberate check below.
    let early = slots.reused_early;
    // Nothing may be reallocated now: a deliberate start on a quarantined slot must be refused.
    let refused_reuse = if quarantined > 0 {
        let q = slots
            .slots
            .iter()
            .position(|s| s.state() == SlotState::Quarantined)
            .unwrap_or(0) as u32;
        slots.start(q).is_err()
    } else {
        true
    };
    // The exit is observed: the child is reaped and the control socket reads EOF.
    let status = ch.wait()?;
    let mut eof = false;
    for _ in 0..1000 {
        match ctl_recv(&ctl) {
            Ok(None) | Err(_) => {
                eof = true;
                break;
            }
            Ok(Some(_)) => {}
        }
    }
    let fenced = slots.exit_observed()?;
    let _ = fs::remove_dir_all(&dir);
    let healthy = !status.success() && eof && slots.all_cleared() && refused_reuse && early == 0;
    let line = format!(
        "{{\"case\":\"kill-{child_role}\",\"window\":{},\"credits\":{},\"in_flight_at_kill\":{in_flight_at_kill},\
         \"quarantined\":{quarantined},\"fenced_after_exit\":{fenced},\"reuse_before_exit_refused\":{refused_reuse},\
         \"early_reuse_attempts\":{early},\"all_cleared_after\":{},\"healthy\":{healthy}}}",
        p.window,
        p.credits,
        slots.all_cleared()
    );
    if !healthy {
        return Err(format!("NO_DATA: {line}").into());
    }
    Ok(line)
}

/// The sender loop, stopping after `p.windows` posted-and-released windows (no END_OF_STREAM: the stream is cut).
fn run_sender_until(ctl: &OwnedFd, pay: &UnixStream, p: Params, slots: &mut Slots) -> R<()> {
    let mut sw = SenderWindows::new(DEFAULT_STALL_MS).map_err(|e| format!("{e:?}"))?;
    let payload = vec![7u8; p.window as usize];
    let mut w = pay;
    let mut wr = Writer::new(&mut w, binding(p), None);
    let (mut sent, mut released) = (0u32, 0u32);
    while released < p.windows {
        if let Some(seq) = sw.take(0).map_err(|e| format!("{e:?}"))?
            && sent < p.windows + u32::from(p.credits)
        {
            slots.start(seq)?;
            wr.send(&payload, false)
                .map_err(|e| format!("send: {e:?}"))?;
            sent += 1;
            continue;
        }
        match ctl_recv(ctl)? {
            Some((b'G', seq)) => sw.granted(seq).map_err(|e| format!("{e:?}"))?,
            Some((b'R', seq)) => {
                slots.complete(seq)?;
                released += 1;
            }
            _ => return Err("NO_DATA: peer left before the kill".into()),
        }
    }
    Ok(())
}

/// The receiver loop, stopping after `p.windows` windows with its later grants still outstanding.
fn run_receiver_until(ctl: &OwnedFd, pay: &UnixStream, p: Params, slots: &mut Slots) -> R<()> {
    let mut ledger = GrantLedger::new(p.window, p.credits).map_err(|e| format!("{e:?}"))?;
    let mut r = pay;
    let mut rd = Reader::new(&mut r, binding(p), None);
    let mut buf = vec![0u8; p.window as usize];
    for _ in 0..p.credits {
        let seq = ledger.grant().map_err(|e| format!("{e:?}"))?;
        slots.start(seq)?;
        ctl_send(ctl, b'G', seq)?;
    }
    for _ in 0..p.windows {
        let got = rd.recv(&mut buf).map_err(|e| format!("recv: {e:?}"))?;
        ledger
            .posted(got.window_seq, got.logical_offset, got.len as u32)
            .map_err(|e| format!("{e:?}"))?;
        ledger
            .released(got.window_seq)
            .map_err(|e| format!("{e:?}"))?;
        slots.complete(got.window_seq)?;
        ctl_send(ctl, b'R', got.window_seq)?;
        let seq = ledger.grant().map_err(|e| format!("{e:?}"))?;
        slots.start(seq)?;
        ctl_send(ctl, b'G', seq)?;
    }
    Ok(())
}

fn selftest(quick: bool) -> R<Vec<String>> {
    let windows = if quick { 16 } else { 128 };
    let sizes: &[u32] = if quick {
        &[64 << 10, 1 << 20]
    } else {
        &[64 << 10, 1 << 20, 16 << 20]
    };
    let credit_set: &[u16] = if quick { &[1, 8] } else { &[1, 8, 32] };
    let mut out = Vec::new();
    for &window in sizes {
        for &credits in credit_set {
            let p = Params {
                window,
                credits,
                windows,
                pace_us: 0,
            };
            let (mibs, max_out) = stream_case(p)?;
            if max_out > u32::from(credits) {
                return Err(format!("NO_DATA: {max_out} outstanding > {credits} credits").into());
            }
            out.push(format!(
                "{{\"case\":\"sweep\",\"window\":{window},\"credits\":{credits},\"windows\":{windows},\
                 \"mib_per_s\":{mibs:.1},\"max_outstanding_windows\":{max_out},\"byte_bound\":{}}}",
                u64::from(window) * u64::from(credits)
            ));
            // (b) paced receiver: about 10 % of this case's unpaced per-window rate.
            if credits == 8 && window == 1 << 20 {
                let per_window_us = (f64::from(window) / f64::from(1u32 << 20) / mibs * 1e6) as u64;
                let paced = Params {
                    pace_us: per_window_us.saturating_mul(9).max(100),
                    windows: windows.min(32),
                    ..p
                };
                let (pmibs, pmax) = stream_case(paced)?;
                let bounded = pmax <= u32::from(credits);
                out.push(format!(
                    "{{\"case\":\"paced\",\"window\":{window},\"credits\":{credits},\"pace_us\":{},\
                     \"mib_per_s\":{pmibs:.1},\"max_outstanding_windows\":{pmax},\"bounded\":{bounded}}}",
                    paced.pace_us
                ));
                if !bounded {
                    return Err("NO_DATA: paced case exceeded the credit bound".into());
                }
            }
        }
    }
    let kp = Params {
        window: 64 << 10,
        credits: 8,
        windows: 1 << 20,
        pace_us: 0,
    };
    out.push(kill_case("sender", kp, 32)?);
    out.push(kill_case("receiver", kp, 32)?);
    out.push("{\"summary\":true,\"label\":\"harness-health-only\",\"healthy\":true}".into());
    Ok(out)
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let r = match args.get(1).map(String::as_str) {
        Some("child") => child(&args[2..]).map(|()| Vec::new()),
        Some("selftest") => selftest(args.iter().any(|a| a == "--quick")),
        _ => Err(
            "usage: relay-probe selftest [--quick] | child <role> <dir> <w> <c> <n> <pace>".into(),
        ),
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
            let _ = writeln!(std::io::stderr(), "relay-probe: {msg}");
            std::process::ExitCode::from(if msg.starts_with("NO_DATA") { 3 } else { 1 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_refuse_reuse_until_the_peers_exit_is_observed() {
        let mut s = Slots::new(2);
        s.start(0).unwrap();
        s.start(1).unwrap();
        assert_eq!(s.peer_died(), 2);
        // Neither quarantined slot can take a new window.
        assert!(s.start(2).is_err() && s.start(3).is_err());
        assert_eq!(s.exit_observed().unwrap(), 2);
        assert!(s.all_cleared());
        // The paired positive: after the observed exit the slots are reusable.
        s.start(2).unwrap();
    }

    /// The child process's entry point under `cargo test` (see `child_command`); does nothing when run directly.
    #[test]
    #[ignore = "entry point of the child process of quick_selftest_with_real_child_processes"]
    fn child_entry() {
        if let Ok(a) = std::env::var("NVSTX_RELAY_CHILD") {
            let args: Vec<String> = a.split(' ').map(String::from).collect();
            child(&args).unwrap();
        }
    }

    // The whole probe with real child processes: every case of the quick self-test.
    #[test]
    fn quick_selftest_with_real_child_processes() {
        let lines = selftest(true).unwrap();
        let text = lines.join("\n");
        assert_eq!(text.matches("\"case\":\"sweep\"").count(), 4, "{text}");
        assert!(text.contains("\"case\":\"paced\"") && text.contains("\"bounded\":true"));
        for c in ["kill-receiver", "kill-sender"] {
            let line = text.lines().find(|l| l.contains(c)).unwrap();
            assert!(line.contains("\"early_reuse_attempts\":0"), "{line}");
            // The death quarantined every window in flight, and only the observed exit fenced them.
            let num = |k: &str| -> u64 {
                let at = line.find(&format!("\"{k}\":")).unwrap() + k.len() + 3;
                line[at..]
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap()
            };
            let (inflight, quarantined) = (num("in_flight_at_kill"), num("quarantined"));
            assert!(inflight > 0 && quarantined == inflight, "{line}");
            assert_eq!(num("fenced_after_exit"), quarantined, "{line}");
            assert!(
                line.contains("\"reuse_before_exit_refused\":true"),
                "{line}"
            );
            assert!(line.contains("\"all_cleared_after\":true"), "{line}");
        }
    }

    #[test]
    fn a_completed_window_frees_its_slot() {
        let mut s = Slots::new(1);
        s.start(0).unwrap();
        assert!(s.start(1).is_err());
        s.complete(0).unwrap();
        s.start(1).unwrap();
    }
}
