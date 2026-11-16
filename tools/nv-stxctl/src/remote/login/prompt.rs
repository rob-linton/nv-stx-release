//! `login`'s terminal prompt (WP-D1-14 (15)): per SEAM-17 §3.24.1, a secret is read only from a TTY without echo or
//! from a 0600 file; this is the TTY half, the file half being [`super::read_password`].
//!
//! - **Only a terminal.** The descriptor (stdin in the CLI) must be a terminal (`isatty`); otherwise the prompt refuses
//!   before reading a byte, and `login` exits 2 before any connection ([`NOT_A_TERMINAL`]).
//! - **Echo off, then restored.** The terminal's settings are saved (`tcgetattr`), `ECHO` is cleared and `ECHONL` and
//!   `ICANON` are set (one edited line; the newline still shows) with `tcsetattr(TCSANOW)`, and a second `tcgetattr`
//!   must show `ECHO` cleared. If any of the three fails, nothing is read: no byte is ever read with echo on. The saved
//!   settings are restored on every path that returns, errors included, by [`EchoOff`]'s `Drop`.
//! - **Known limit:** a signal that ends the process mid-prompt (Ctrl-C's `SIGINT`, `SIGTERM`, `SIGHUP`) skips that
//!   `Drop`, so the terminal may be left with echo off (`stty sane` or `reset` restores it). Restoring it there would
//!   need a signal handler, which needs `unsafe`, and nv-stxctl is `forbid(unsafe_code)`.
//! - **Bounds:** one line of at most [`MAX_PASSWORD_FILE`] bytes with its `\n` (end of input ends it too), the line
//!   without its `\n`, not empty, UTF-8. The prompt `Password: ` goes to stderr; the password is never printed and never
//!   in an error message, and its buffer is zeroed after use, best effort ([`Wiped`]).

use std::io::Write;
use std::os::fd::BorrowedFd;

use rustix::io::Errno;
use rustix::termios::{self, LocalModes, OptionalActions, Termios};

use super::{MAX_PASSWORD_FILE, Wiped};

/// The refusal of a `login --password-prompt` whose stdin is not a terminal.
pub(crate) const NOT_A_TERMINAL: &str = "--password-prompt and stdin is not a terminal: give --password-file <path> (a \
     regular 0600 file you own) or --password-ssm <parameter>, or run login on a terminal to be prompted with echo off";

/// The prompt written to stderr.
pub(crate) const PROMPT: &str = "Password: ";

/// The terminal's settings as they were before the prompt, put back when dropped (also on an error path).
struct EchoOff<'a> {
    tty: BorrowedFd<'a>,
    saved: Termios,
    restored: bool,
}

impl EchoOff<'_> {
    /// Puts the saved settings back.
    fn restore(&mut self) -> Result<(), Errno> {
        self.restored = true;
        termios::tcsetattr(self.tty, OptionalActions::Now, &self.saved)
    }
}

impl Drop for EchoOff<'_> {
    fn drop(&mut self) {
        if !self.restored {
            let _ = self.restore();
        }
    }
}

/// The password typed on `tty` with echo off (per SEAM-17 §3.24.1, INV-MGT-37); see the module documentation.
///
/// # Errors
/// A message that never holds the password: `tty` is not a terminal, its echo could not be turned off, or the line
/// is unreadable, too long, empty or not UTF-8.
pub(crate) fn prompt_password(tty: BorrowedFd<'_>, err: &mut impl Write) -> Result<Wiped, String> {
    prompt_with(tty, err, || {})
}

/// [`prompt_password`], with `before_read` run once echo is off and right before the read (the tests' hook: it reads
/// the settings in force and types the line on the pseudo-terminal's other side).
pub(super) fn prompt_with(
    tty: BorrowedFd<'_>,
    err: &mut impl Write,
    before_read: impl FnOnce(),
) -> Result<Wiped, String> {
    // SEAM-17 INV-MGT-37: a secret comes from a TTY, a descriptor or a 0600 file; a pipe or /dev/null on stdin is none
    if !termios::isatty(tty) {
        return Err(NOT_A_TERMINAL.to_owned());
    }
    prompt_on_terminal(tty, err, before_read)
}

/// [`prompt_with`] after the `isatty` check: every step that could leave echo on refuses before the read.
pub(super) fn prompt_on_terminal(
    tty: BorrowedFd<'_>,
    err: &mut impl Write,
    before_read: impl FnOnce(),
) -> Result<Wiped, String> {
    let saved = termios::tcgetattr(tty)
        .map_err(|e| format!("cannot read the terminal's settings ({e}); nothing was read"))?;
    let mut quiet = saved.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    quiet
        .local_modes
        .insert(LocalModes::ECHONL | LocalModes::ICANON);
    termios::tcsetattr(tty, OptionalActions::Now, &quiet)
        .map_err(|e| format!("cannot turn the terminal's echo off ({e}); nothing was read"))?;
    let mut guard = EchoOff {
        tty,
        saved,
        restored: false,
    };
    // tcsetattr succeeds when any one change took, so the echo bit is read back: never a read with echo on
    match termios::tcgetattr(tty) {
        Ok(now) if !now.local_modes.contains(LocalModes::ECHO) => {}
        Ok(_) => return Err("the terminal kept its echo on; nothing was read".to_owned()),
        Err(e) => {
            return Err(format!(
                "cannot read the terminal's settings ({e}); nothing was read"
            ));
        }
    }
    let _ = err.write_all(PROMPT.as_bytes());
    let _ = err.flush();
    before_read();
    let line = read_line(tty);
    if guard.restore().is_err() {
        let _ = writeln!(
            err,
            "nv-stxctl: the terminal's settings could not be restored; run `stty sane` if echo stays off"
        );
    }
    line
}

/// One line from `fd`: read until a `\n` or the end of input, at most [`MAX_PASSWORD_FILE`] bytes with the `\n`; the
/// line without it must be non-empty UTF-8.
///
/// # Errors
/// A message that never holds the line.
pub(super) fn read_line(fd: BorrowedFd<'_>) -> Result<Wiped, String> {
    let max = usize::try_from(MAX_PASSWORD_FILE).unwrap_or(4096);
    // allocated once at its full size, so the buffer never reallocates and leaves no unzeroed copy behind
    let mut buf = Wiped(vec![0u8; max]);
    let mut len = 0;
    loop {
        let Some(free) = buf.0.get_mut(len..).filter(|f| !f.is_empty()) else {
            return Err(format!(
                "the password is longer than {} bytes",
                max.saturating_sub(1)
            ));
        };
        match rustix::io::read(fd, free) {
            Ok(0) => break,
            Ok(n) => {
                let got = buf.0.get(len..len + n).unwrap_or_default();
                if let Some(i) = got.iter().position(|&b| b == b'\n') {
                    len += i;
                    break;
                }
                len += n;
            }
            Err(Errno::INTR) => {}
            Err(e) => return Err(format!("cannot read the password: {e}")),
        }
    }
    // the bytes past the line are zeroed before the truncation, as `Wiped` zeroes only the kept length
    if let Some(tail) = buf.0.get_mut(len..) {
        tail.fill(0);
    }
    buf.0.truncate(len);
    if buf.0.is_empty() {
        return Err("no password was given".to_owned());
    }
    if std::str::from_utf8(&buf.0).is_err() {
        return Err("the password is not UTF-8 text".to_owned());
    }
    Ok(buf)
}

#[cfg(test)]
pub(super) mod tests;
