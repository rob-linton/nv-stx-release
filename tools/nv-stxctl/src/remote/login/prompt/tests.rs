//! The terminal prompt (WP-D1-14 (15)) on a real pseudo-terminal from rustix `pty`, and its refusals on descriptors
//! that are not terminals. Every password here is an obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{Mode, OFlags};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};

use super::*;

const TYPED: &[u8] = b"pw-fake-pty-not-a-secret";
/// What the slave side writes after the read, so the master's reader knows the echo (if any) came before it.
const SENTINEL: &[u8] = b"END-OF-TEST";

/// A pseudo-terminal: (master, slave). A builder without one is a broken harness, never a pass: it panics `HARNESS`.
pub(in crate::remote::login) fn pty() -> (OwnedFd, OwnedFd) {
    fn harness(what: &str, e: Errno) -> ! {
        panic!(
            "HARNESS: cannot open a pseudo-terminal ({what}: {e}); this test needs /dev/ptmx and /dev/pts"
        )
    }
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
        .unwrap_or_else(|e| harness("openpt", e));
    grantpt(&master).unwrap_or_else(|e| harness("grantpt", e));
    unlockpt(&master).unwrap_or_else(|e| harness("unlockpt", e));
    let name = ptsname(&master, Vec::new()).unwrap_or_else(|e| harness("ptsname", e));
    let slave = rustix::fs::open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap_or_else(|e| harness("open the slave", e));
    (master, slave)
}

pub(in crate::remote::login) fn write_all(fd: BorrowedFd<'_>, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let n = rustix::io::write(fd, bytes).unwrap();
        bytes = &bytes[n..];
    }
}

/// Everything the master reads up to and including the slave's [`SENTINEL`]: the terminal's echo of what was typed,
/// if any, comes before it, as both travel the same output queue in order.
fn master_output_until_sentinel(master: &OwnedFd, slave: &OwnedFd) -> Vec<u8> {
    write_all(slave.as_fd(), SENTINEL);
    let mut seen = Vec::new();
    let mut b = [0u8; 256];
    while !seen.windows(SENTINEL.len()).any(|w| w == SENTINEL) {
        assert!(seen.len() < 64 * 1024, "HARNESS: no sentinel from the pty");
        let n = rustix::io::read(master, &mut b).unwrap();
        assert!(n > 0, "HARNESS: the pty master closed");
        seen.extend_from_slice(&b[..n]);
    }
    seen
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The refusal in `r` (`Wiped` has no `Debug`, so that no password can be formatted, and `unwrap_err` needs one).
fn refused(r: Result<Wiped, String>) -> String {
    match r {
        Ok(_) => panic!("the prompt accepted what it must refuse"),
        Err(e) => e,
    }
}

/// The terminal's whole settings, in a comparable form (`Termios` has no `PartialEq`; its `Debug` prints every
/// field, the control characters and both speeds included).
fn settings(fd: &OwnedFd) -> String {
    format!("{:?}", tcgetattr(fd).unwrap())
}

/// ALLOW (authn): on a real pty, the prompt reads the line typed on the master, with `ECHO` cleared (and `ECHONL`
/// set) in the settings in force during the read; the master receives no echo of the password; the terminal's
/// settings afterwards equal those before; stderr has the prompt only.
#[test]
fn the_prompt_reads_a_line_with_echo_off_and_restores_the_terminal() {
    let (master, slave) = pty();
    let before = settings(&slave);
    assert!(
        tcgetattr(&slave)
            .unwrap()
            .local_modes
            .contains(LocalModes::ECHO),
        "HARNESS: a fresh pty should echo"
    );
    let mut during = None;
    let mut err = Vec::new();
    let pw = prompt_with(slave.as_fd(), &mut err, || {
        during = Some(tcgetattr(&slave).unwrap().local_modes);
        let mut line = TYPED.to_vec();
        line.push(b'\n');
        write_all(master.as_fd(), &line);
    })
    .unwrap();
    assert_eq!(pw.0, TYPED);
    let during = during.expect("the hook ran before the read");
    assert!(!during.contains(LocalModes::ECHO), "{during:?}");
    assert!(
        during.contains(LocalModes::ECHONL | LocalModes::ICANON),
        "{during:?}"
    );
    assert_eq!(settings(&slave), before, "the settings are restored");
    assert_eq!(err, PROMPT.as_bytes());
    let echoed = master_output_until_sentinel(&master, &slave);
    assert!(
        !contains(&echoed, TYPED),
        "the terminal echoed the password: {:?}",
        String::from_utf8_lossy(&echoed)
    );
}

/// The oracle of the no-echo check can fail: the same pty with its default settings (echo on) shows the typed line
/// on the master before the sentinel.
#[test]
fn the_echo_oracle_sees_a_line_typed_with_echo_on() {
    let (master, slave) = pty();
    let mut line = TYPED.to_vec();
    line.push(b'\n');
    write_all(master.as_fd(), &line);
    let read = read_line(slave.as_fd()).unwrap();
    assert_eq!(read.0, TYPED);
    let echoed = master_output_until_sentinel(&master, &slave);
    assert!(
        contains(&echoed, TYPED),
        "{:?}",
        String::from_utf8_lossy(&echoed)
    );
}

/// DENY, then the restore on an error path: an empty line is refused, without the password in the message, and the
/// terminal's settings are still those before the prompt.
#[test]
fn a_refused_line_still_restores_the_terminal() {
    let (master, slave) = pty();
    let before = settings(&slave);
    let mut err = Vec::new();
    let e = refused(prompt_with(slave.as_fd(), &mut err, || {
        write_all(master.as_fd(), b"\n")
    }));
    assert!(e.contains("no password"), "{e}");
    assert_eq!(settings(&slave), before);
}

/// A pipe holding `bytes`, the writer closed: (reader).
fn pipe_with(bytes: &[u8]) -> OwnedFd {
    let (r, mut w) = std::io::pipe().unwrap();
    std::io::Write::write_all(&mut w, bytes).unwrap();
    drop(w);
    r.into()
}

/// DENY (authn): a descriptor that is not a terminal (a pipe holding a password line, /dev/null) is refused with
/// [`NOT_A_TERMINAL`]: no prompt is written, the hook never runs and the pipe's bytes are all still unread. Past the
/// `isatty` check, a failing `tcgetattr` (the same pipe) refuses as well, before anything is read or prompted.
#[test]
fn a_descriptor_that_is_not_a_terminal_is_refused_without_reading() {
    let line = b"pw-fake-pipe\n";
    let pipe = pipe_with(line);
    let null = std::fs::File::open("/dev/null").unwrap();
    for fd in [pipe.as_fd(), null.as_fd()] {
        let mut err = Vec::new();
        let e = refused(prompt_with(fd, &mut err, || panic!("the read was reached")));
        assert_eq!(e, NOT_A_TERMINAL);
        assert!(err.is_empty(), "no prompt off a terminal");
        assert!(!e.contains("pw-fake"));
    }
    let mut err = Vec::new();
    let e = refused(prompt_on_terminal(pipe.as_fd(), &mut err, || {
        panic!("the read was reached")
    }));
    assert!(
        e.contains("cannot read the terminal's settings") && e.contains("nothing was read"),
        "{e}"
    );
    assert!(err.is_empty());
    let mut rest = Vec::new();
    std::fs::File::from(pipe).read_to_end(&mut rest).unwrap();
    assert_eq!(rest, line, "nothing was read from the descriptor");
}

/// The line bounds, on pipes: a line of 4095 bytes plus its `\n` (the 4 KiB bound) and a line ended by the end of
/// input are read; one byte more, an empty line, an empty input and a non-UTF-8 line are refused, never echoed.
#[test]
fn read_line_bounds() {
    let max = usize::try_from(MAX_PASSWORD_FILE).unwrap();
    let mut long = vec![b'a'; max - 1];
    long.push(b'\n');
    assert_eq!(
        read_line(pipe_with(&long).as_fd()).unwrap().0.len(),
        max - 1
    );
    assert_eq!(
        read_line(pipe_with(b"pw-fake").as_fd()).unwrap().0,
        b"pw-fake"
    );
    assert_eq!(
        read_line(pipe_with(b"pw-fake\nnext\n").as_fd()).unwrap().0,
        b"pw-fake"
    );
    let mut over = vec![b'a'; max];
    over.push(b'\n');
    for (bad, why) in [
        (over.as_slice(), "longer than"),
        (b"\n".as_slice(), "no password"),
        (b"".as_slice(), "no password"),
        (b"pw\xff\n".as_slice(), "not UTF-8"),
    ] {
        let e = refused(read_line(pipe_with(bad).as_fd()));
        assert!(e.contains(why), "{e}");
        assert!(!e.contains("pw") && !e.contains("aaaa"), "{e}");
    }
}
