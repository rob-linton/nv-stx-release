//! The worker unit control helper, `nv-stx-worker-ctl` (S4.23 task 5; SEAM-19 §3.5, OD-DEP-06; SEAM-16 §12.2 R-02): the
//! one path a broker takes to start, stop and kill its own pool's worker units, on every polkit version.
//!
//! polkit 0.105 (Ubuntu 22.04) runs no JavaScript rules, so a broker's own `systemctl` call is refused there
//! ("Interactive authentication required"). Each role's broker instead connects to its pool's socket, which systemd
//! listens on as root: `nv-stx-worker-ctl-storage.socket` (`/run/nv-stx/worker-ctl/storage.sock`, group
//! `nvstx-storage`) and `nv-stx-worker-ctl-lb.socket` (`/run/nv-stx/worker-ctl/lb.sock`, group `nvstx-lb`), both mode
//! 0660 with `Accept=yes`. Each connection starts one short-lived root instance of the role's own `nv-stx-worker-ctl`
//! bin, which holds no capability: PID 1 authorises uid 0 on its private bus without polkit. The polkit rules stay
//! shipped and are no longer on this path.
//!
//! - **The wire.** One fixed-size `SOCK_SEQPACKET` message each way, and never a unit name or any free text from the
//!   peer. The request ([`Request`], [`REQUEST_LEN`] bytes) is `version` (u8, [`VERSION`]), `verb` (u8: start 1,
//!   stop 2, kill 3) and `slot_uid` (u32 LE). The reply ([`Reply`], [`REPLY_LEN`] bytes) is `status` (u8, [`Status`])
//!   and `code` (i32 LE: systemctl's exit code when it ran, -1 when a signal ended it, else 0).
//! - **The checks** ([`decide`], pure), all before any child runs: the `SO_PEERCRED` uid must be the pool's account
//!   (root and every other uid are refused); the request must be exactly [`REQUEST_LEN`] bytes of this version with a
//!   known verb; the slot must be one of the pool's. Which pool, and so which account and range, is fixed by the bin
//!   the unit runs (each role ships its own, holding only its own pool), never by the peer.
//! - **The call.** The helper names the unit itself and runs `/usr/bin/systemctl --no-ask-password <verb> <unit>` by
//!   absolute path, with a cleared environment, a fixed argv, no shell and a bounded wait ([`SYSTEMCTL_TIMEOUT`]), the
//!   child killed when the bound runs out. Kill is `kill --kill-whom=all --signal=SIGKILL`.
//! - **The client** ([`request`]): the broker's half, used by `systemd::WorkerUnits` after its own range check.

use std::ffi::OsString;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use rustix::net::sockopt::{Timeout, set_socket_timeout, socket_peercred};
use rustix::net::{RecvFlags, SendFlags};

/// The wire version the request's first byte carries.
pub const VERSION: u8 = 1;

/// A request's length: version, verb and the slot uid (u32 LE).
pub const REQUEST_LEN: usize = 6;

/// A reply's length: status and code (i32 LE).
pub const REPLY_LEN: usize = 5;

/// nv-stx-storage's socket (`nv-stx-worker-ctl-storage.socket`).
pub const STORAGE_SOCKET: &str = "/run/nv-stx/worker-ctl/storage.sock";

/// nv-stx-lb's socket (`nv-stx-worker-ctl-lb.socket`).
pub const LB_SOCKET: &str = "/run/nv-stx/worker-ctl/lb.sock";

/// systemctl, by absolute path (never looked up on `PATH`).
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// How long one systemctl call may take before the child is killed and the request answered [`Status::Timeout`].
pub const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the helper waits for the request after the connection was accepted.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(5);

/// How long the client waits for the reply: above the helper's own bound, below its unit's `RuntimeMaxSec=45s`.
pub const REPLY_DEADLINE: Duration = Duration::from_secs(40);

/// How often the wait polls the child.
const POLL: Duration = Duration::from_millis(10);

/// The most of systemctl's stderr kept for the helper's log (it never crosses the wire).
const STDERR_BYTES: u64 = 4096;

/// sysexits `EX_USAGE`: the bin was run with another argv than its unit's.
const EX_USAGE: u8 = 64;

/// sysexits `EX_SOFTWARE`: fd 0 is not a connection the helper can answer.
const EX_SOFTWARE: u8 = 70;

/// What a broker asks systemd to do with a worker unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Start,
    Stop,
    Kill,
}

impl Verb {
    /// The verb's wire byte.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Verb::Start => 1,
            Verb::Stop => 2,
            Verb::Kill => 3,
        }
    }

    /// The verb of wire byte `b`, or `None` for any other byte.
    #[must_use]
    pub const fn from_code(b: u8) -> Option<Self> {
        match b {
            1 => Some(Verb::Start),
            2 => Some(Verb::Stop),
            3 => Some(Verb::Kill),
            _ => None,
        }
    }

    /// The systemctl words of the verb, before the unit.
    const fn words(self) -> &'static [&'static str] {
        match self {
            Verb::Start => &["start"],
            Verb::Stop => &["stop"],
            Verb::Kill => &["kill", "--kill-whom=all", "--signal=SIGKILL"],
        }
    }
}

/// One request: a verb on one slot's unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub verb: Verb,
    pub slot_uid: u32,
}

impl Request {
    /// The request's wire bytes.
    #[must_use]
    pub fn encode(self) -> [u8; REQUEST_LEN] {
        let [a, b, c, d] = self.slot_uid.to_le_bytes();
        [VERSION, self.verb.code(), a, b, c, d]
    }

    /// The request of `bytes`: exactly [`REQUEST_LEN`] bytes, this [`VERSION`] and a known verb.
    ///
    /// # Errors
    /// [`Refusal::Length`], [`Refusal::Version`] or [`Refusal::Verb`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        let &[version, verb, a, b, c, d] = bytes else {
            return Err(Refusal::Length(bytes.len()));
        };
        if version != VERSION {
            return Err(Refusal::Version(version));
        }
        let verb = Verb::from_code(verb).ok_or(Refusal::Verb(verb))?;
        Ok(Self {
            verb,
            slot_uid: u32::from_le_bytes([a, b, c, d]),
        })
    }
}

/// The outcome a reply carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// systemctl ran and exited 0.
    Done,
    /// systemctl ran and exited non-zero (`code`), or a signal ended it (`code` -1).
    Failed,
    /// systemctl did not finish within [`SYSTEMCTL_TIMEOUT`]; it was killed and the unit's state is unknown.
    Timeout,
    /// systemctl did not start.
    Spawn,
    /// The request was not [`REQUEST_LEN`] bytes of this version with a known verb; nothing ran.
    BadRequest,
    /// The peer is not the pool's account; nothing ran.
    Peer,
    /// The uid is not a slot of the pool; nothing ran.
    NotASlot,
    /// The helper could not resolve its pool's account; nothing ran.
    Unavailable,
}

impl Status {
    /// The status's wire byte.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Status::Done => 0,
            Status::Failed => 1,
            Status::Timeout => 2,
            Status::Spawn => 3,
            Status::BadRequest => 4,
            Status::Peer => 5,
            Status::NotASlot => 6,
            Status::Unavailable => 7,
        }
    }

    /// The status of wire byte `b`, or `None` for any other byte.
    #[must_use]
    pub const fn from_code(b: u8) -> Option<Self> {
        match b {
            0 => Some(Status::Done),
            1 => Some(Status::Failed),
            2 => Some(Status::Timeout),
            3 => Some(Status::Spawn),
            4 => Some(Status::BadRequest),
            5 => Some(Status::Peer),
            6 => Some(Status::NotASlot),
            7 => Some(Status::Unavailable),
            _ => None,
        }
    }
}

/// One reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    pub status: Status,
    /// systemctl's exit code under [`Status::Failed`] (-1 for a signal), else 0.
    pub code: i32,
}

impl Reply {
    const fn of(status: Status) -> Self {
        Self { status, code: 0 }
    }

    /// The reply's wire bytes.
    #[must_use]
    pub fn encode(self) -> [u8; REPLY_LEN] {
        let [a, b, c, d] = self.code.to_le_bytes();
        [self.status.code(), a, b, c, d]
    }

    /// The reply of `bytes`, or `None` unless it is exactly [`REPLY_LEN`] bytes with a known status.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &[status, a, b, c, d] = bytes else {
            return None;
        };
        Some(Self {
            status: Status::from_code(status)?,
            code: i32::from_le_bytes([a, b, c, d]),
        })
    }
}

/// Why the helper refused a request before running anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The request was this many bytes, not [`REQUEST_LEN`].
    Length(usize),
    /// The request's version byte.
    Version(u8),
    /// The request's verb byte.
    Verb(u8),
    /// The peer's uid, which is not the pool's account.
    Peer(u32),
    /// The request's uid, which is not a slot of the pool.
    NotASlot(u32),
    /// The pool's account could not be resolved.
    NoAccount,
}

impl Refusal {
    /// The reply status of the refusal.
    #[must_use]
    pub const fn status(self) -> Status {
        match self {
            Refusal::Length(_) | Refusal::Version(_) | Refusal::Verb(_) => Status::BadRequest,
            Refusal::Peer(_) => Status::Peer,
            Refusal::NotASlot(_) => Status::NotASlot,
            Refusal::NoAccount => Status::Unavailable,
        }
    }
}

/// A pool's slot check and unit name: the unit of slot `uid`, or `None` when `uid` is not a slot of the pool (the role
/// supplies it from its own `nv_stx_config::worker_slots` type).
pub type UnitOf = fn(u32) -> Option<String>;

/// What the helper does with one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Run `argv` (systemctl by absolute path first) on `unit`.
    Allow { unit: String, argv: Vec<String> },
    /// Run nothing.
    Refuse(Refusal),
}

/// The helper's checks, pure and in order: the peer `peer_uid` must be the pool's account `account_uid` (`None`, or
/// root, when it could not be resolved: everything is refused), `request` must decode, and its slot must be one of
/// `unit_of`'s pool. Only then is the argv built, from the checked unit alone.
#[must_use]
pub fn decide(
    peer_uid: u32,
    account_uid: Option<u32>,
    unit_of: UnitOf,
    request: &[u8],
) -> Decision {
    // root is never a pool's account (SEAM-19 §3.3), so an account that resolves to 0 refuses everything
    let Some(account) = account_uid.filter(|a| *a != 0) else {
        return Decision::Refuse(Refusal::NoAccount);
    };
    // 1. who: the pool's own account only; root, the other pool's account and every other uid are refused
    if peer_uid != account {
        return Decision::Refuse(Refusal::Peer(peer_uid));
    }
    // 2. what: one fixed-size request of this version with a known verb
    let r = match Request::decode(request) {
        Ok(r) => r,
        Err(e) => return Decision::Refuse(e),
    };
    // 3. which unit: a slot of this pool only, named by the helper, never by the peer
    let Some(unit) = unit_of(r.slot_uid) else {
        return Decision::Refuse(Refusal::NotASlot(r.slot_uid));
    };
    let mut argv = vec![SYSTEMCTL.to_owned(), "--no-ask-password".to_owned()];
    argv.extend(r.verb.words().iter().map(|w| (*w).to_owned()));
    argv.push(unit.clone());
    Decision::Allow { unit, argv }
}

/// Runs `argv[1..]` under `program` (systemctl in production) with a cleared environment, no stdin or stdout and a
/// bounded wait; the child is killed when `timeout` runs out.
fn run(program: &[OsString], argv: &[String], timeout: Duration) -> (Reply, String) {
    let Some((prog, lead)) = program.split_first() else {
        return (Reply::of(Status::Spawn), String::new());
    };
    let mut child = match Command::new(prog)
        .args(lead)
        .args(argv.iter().skip(1))
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return (Reply::of(Status::Spawn), e.to_string()),
    };
    // stderr is drained on its own thread, so a chatty child never blocks on a full pipe
    let stderr = child.stderr.take().map(|err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.take(STDERR_BYTES).read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        })
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(POLL),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return (Reply::of(Status::Timeout), String::new());
            }
        }
    };
    let stderr = stderr.and_then(|h| h.join().ok()).unwrap_or_default();
    if status.success() {
        return (Reply::of(Status::Done), stderr);
    }
    (
        Reply {
            status: Status::Failed,
            code: status.code().unwrap_or(-1),
        },
        stderr,
    )
}

/// Answers the one request on `conn` for the pool of `account_uid` and `unit_of`: the checks of [`decide`], then
/// systemctl, then the reply. Returns the reply sent (or that could not be sent).
#[must_use]
pub fn serve(conn: BorrowedFd<'_>, account_uid: Option<u32>, unit_of: UnitOf) -> Reply {
    serve_with(
        conn,
        account_uid,
        unit_of,
        &[OsString::from(SYSTEMCTL)],
        SYSTEMCTL_TIMEOUT,
    )
}

fn serve_with(
    conn: BorrowedFd<'_>,
    account_uid: Option<u32>,
    unit_of: UnitOf,
    program: &[OsString],
    timeout: Duration,
) -> Reply {
    let reply = answer(conn, account_uid, unit_of, program, timeout);
    if let Err(e) = rustix::net::send(conn, &reply.encode(), SendFlags::NOSIGNAL) {
        tracing::warn!(error = %e, "worker-ctl: the reply was not sent");
    }
    reply
}

fn answer(
    conn: BorrowedFd<'_>,
    account_uid: Option<u32>,
    unit_of: UnitOf,
    program: &[OsString],
    timeout: Duration,
) -> Reply {
    // the kernel's credentials of the connecting process, never anything the peer says
    let peer = match socket_peercred(conn) {
        Ok(c) => c.uid.as_raw(),
        Err(e) => {
            tracing::warn!(error = %e, "worker-ctl: refused: no peer credentials");
            return Reply::of(Status::Peer);
        }
    };
    if let Err(e) = set_socket_timeout(conn, Timeout::Recv, Some(REQUEST_DEADLINE)) {
        tracing::warn!(error = %e, "worker-ctl: refused: the request deadline was not set");
        return Reply::of(Status::BadRequest);
    }
    // one byte more than a request: a longer message is cut there, so it still reads as too long and is refused
    let mut buf = [0_u8; REQUEST_LEN + 1];
    let request = match rustix::net::recv(conn, &mut buf, RecvFlags::empty()) {
        Ok((n, _)) => buf.get(..n).unwrap_or_default(),
        Err(e) => {
            tracing::warn!(peer, error = %e, "worker-ctl: refused: no request");
            return Reply::of(Status::BadRequest);
        }
    };
    match decide(peer, account_uid, unit_of, request) {
        Decision::Refuse(why) => {
            tracing::warn!(peer, refusal = ?why, "worker-ctl: refused; systemctl not run");
            Reply::of(why.status())
        }
        Decision::Allow { unit, argv } => {
            let (reply, stderr) = run(program, &argv, timeout);
            if reply.status == Status::Done {
                tracing::info!(peer, %unit, verb = argv.get(2).map_or("", String::as_str), "worker-ctl: done");
            } else {
                tracing::warn!(peer, %unit, status = ?reply.status, code = reply.code, %stderr, "worker-ctl: systemctl did not succeed");
            }
            reply
        }
    }
}

/// The bin's main: the argv must be exactly `serve` (the unit's `ExecStart`), and fd 0 the accepted connection
/// (`StandardInput=socket`); then `account` resolves the pool's account (`None`: every request is refused) and one
/// request is answered. Exit 0 once a reply was attempted, whatever it said (the outcome is in the log and the reply).
#[must_use]
pub fn main(account: fn() -> Option<u32>, unit_of: UnitOf) -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args != [OsString::from("serve")] {
        tracing::error!("worker-ctl: refused: the argv is not `serve`");
        return ExitCode::from(EX_USAGE);
    }
    let stdin = std::io::stdin();
    let conn = stdin.as_fd();
    if socket_peercred(conn).is_err() {
        tracing::error!("worker-ctl: refused: fd 0 is not a connected socket");
        return ExitCode::from(EX_SOFTWARE);
    }
    let _ = serve(conn, account(), unit_of);
    ExitCode::SUCCESS
}

/// The client: sends `req` to the helper on `socket` and returns its reply, waiting at most `deadline` for it.
///
/// # Errors
/// The socket could not be reached, the exchange failed or ran out of time (`WouldBlock`), or the reply was malformed
/// (`InvalidData`).
pub fn request(socket: &Path, req: Request, deadline: Duration) -> io::Result<Reply> {
    let conn = super::connect(socket)?;
    set_socket_timeout(&conn, Timeout::Send, Some(deadline))?;
    set_socket_timeout(&conn, Timeout::Recv, Some(deadline))?;
    let sent = rustix::net::send(&conn, &req.encode(), SendFlags::NOSIGNAL)?;
    if sent != REQUEST_LEN {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "worker-ctl: request sent short",
        ));
    }
    let mut buf = [0_u8; REPLY_LEN];
    // TRUNC: the length is the message's own, so a long reply is malformed rather than read short; 0 is the
    // helper's end of the connection without a reply
    let (_, len) = rustix::net::recv(&conn, &mut buf, RecvFlags::TRUNC)?;
    let reply = (len == REPLY_LEN).then(|| Reply::decode(&buf)).flatten();
    reply.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "worker-ctl: malformed reply"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // unit tests; SEAM-01 §3.11
mod tests {
    use super::*;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use std::os::fd::OwnedFd;
    use std::path::PathBuf;

    /// Storage-shaped and lb-shaped test pools (the services' own pools are tested in their bins with their real slot
    /// types).
    fn storage_unit(uid: u32) -> Option<String> {
        (1_000_000..=1_001_023)
            .contains(&uid)
            .then(|| format!("nvstx-worker@{uid}.service"))
    }

    fn lb_unit(uid: u32) -> Option<String> {
        (1_065_536..=1_069_631)
            .contains(&uid)
            .then(|| format!("nvstx-lbworker@{uid}.service"))
    }

    /// Stand-in account uids for nvstx-storage and nvstx-lb.
    const STORAGE: u32 = 997;
    const LB: u32 = 996;

    fn req(verb: Verb, slot_uid: u32) -> [u8; REQUEST_LEN] {
        Request { verb, slot_uid }.encode()
    }

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn the_codec_is_the_fixed_layout() {
        assert_eq!(req(Verb::Start, 1_000_000), [1, 1, 0x40, 0x42, 0x0f, 0x00]);
        assert_eq!(req(Verb::Stop, 1_000_000)[1], 2);
        assert_eq!(req(Verb::Kill, 1_000_000)[1], 3);
        for verb in [Verb::Start, Verb::Stop, Verb::Kill] {
            for slot_uid in [0, 1_000_000, u32::MAX] {
                let r = Request { verb, slot_uid };
                assert_eq!(Request::decode(&r.encode()), Ok(r));
            }
        }
        let r = Reply {
            status: Status::Failed,
            code: -1,
        };
        assert_eq!(r.encode(), [1, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(Reply::decode(&r.encode()), Some(r));
        for b in 0..=7 {
            assert_eq!(Status::from_code(b).map(Status::code), Some(b));
        }
        for b in 0..=3 {
            assert_eq!(Verb::from_code(b).map(Verb::code), (b != 0).then_some(b));
        }
    }

    #[test]
    fn deny_the_codec_refuses_short_long_versions_and_verbs() {
        let good = req(Verb::Start, 1_000_000);
        assert_eq!(Request::decode(&[]), Err(Refusal::Length(0)));
        assert_eq!(Request::decode(&good[..5]), Err(Refusal::Length(5)));
        let mut long = good.to_vec();
        long.push(0);
        assert_eq!(Request::decode(&long), Err(Refusal::Length(7)));
        for v in [0, 2, 0xff] {
            let mut b = good;
            b[0] = v;
            assert_eq!(Request::decode(&b), Err(Refusal::Version(v)));
        }
        for v in [0, 4, 0xff] {
            let mut b = good;
            b[1] = v;
            assert_eq!(Request::decode(&b), Err(Refusal::Verb(v)));
        }
        assert_eq!(Reply::decode(&[0, 0, 0, 0]), None);
        assert_eq!(Reply::decode(&[0, 0, 0, 0, 0, 0]), None);
        assert_eq!(Reply::decode(&[8, 0, 0, 0, 0]), None);
    }

    /// ALLOW: the pool's own account, a slot of its pool, each verb: exactly systemctl's argv, by absolute path.
    #[test]
    fn allow_the_pools_account_gets_the_exact_argv() {
        for (verb, words) in [
            (Verb::Start, &["start"][..]),
            (Verb::Stop, &["stop"][..]),
            (
                Verb::Kill,
                &["kill", "--kill-whom=all", "--signal=SIGKILL"][..],
            ),
        ] {
            let mut want = argv(&["/usr/bin/systemctl", "--no-ask-password"]);
            want.extend(argv(words));
            let mut storage = want.clone();
            storage.push("nvstx-worker@1000000.service".to_owned());
            assert_eq!(
                decide(STORAGE, Some(STORAGE), storage_unit, &req(verb, 1_000_000)),
                Decision::Allow {
                    unit: "nvstx-worker@1000000.service".to_owned(),
                    argv: storage
                }
            );
            let mut lb = want;
            lb.push("nvstx-lbworker@1065536.service".to_owned());
            assert_eq!(
                decide(LB, Some(LB), lb_unit, &req(verb, 1_065_536)),
                Decision::Allow {
                    unit: "nvstx-lbworker@1065536.service".to_owned(),
                    argv: lb
                }
            );
        }
    }

    /// DENY: every refusal case, each before any argv exists.
    #[test]
    fn deny_every_other_peer_slot_and_request() {
        let start = req(Verb::Start, 1_000_000);
        // a peer that is not the pool's account: root, another uid, the other pool's account
        for peer in [0, 1000, LB, 65534, u32::MAX] {
            assert_eq!(
                decide(peer, Some(STORAGE), storage_unit, &start),
                Decision::Refuse(Refusal::Peer(peer)),
                "{peer}"
            );
        }
        assert_eq!(
            decide(STORAGE, Some(LB), lb_unit, &req(Verb::Start, 1_065_536)),
            Decision::Refuse(Refusal::Peer(STORAGE))
        );
        // no account, or an account resolved to root: nothing is allowed, root's own request included
        assert_eq!(
            decide(STORAGE, None, storage_unit, &start),
            Decision::Refuse(Refusal::NoAccount)
        );
        assert_eq!(
            decide(0, Some(0), storage_unit, &start),
            Decision::Refuse(Refusal::NoAccount)
        );
        // slots outside the pool: next to the range, 0, the other pool's, outside both
        for slot in [
            1_001_024,
            999_999,
            0,
            1_065_536,
            1_069_631,
            2_000_000,
            u32::MAX,
        ] {
            for verb in [Verb::Start, Verb::Stop, Verb::Kill] {
                assert_eq!(
                    decide(STORAGE, Some(STORAGE), storage_unit, &req(verb, slot)),
                    Decision::Refuse(Refusal::NotASlot(slot)),
                    "storage {slot}"
                );
            }
        }
        for slot in [1_000_000, 1_001_023, 1_065_535, 1_069_632, 0, u32::MAX] {
            assert_eq!(
                decide(LB, Some(LB), lb_unit, &req(Verb::Kill, slot)),
                Decision::Refuse(Refusal::NotASlot(slot)),
                "lb {slot}"
            );
        }
        // an unknown verb, a bad version, short and long requests
        let mut bad = start;
        bad[1] = 9;
        assert_eq!(
            decide(STORAGE, Some(STORAGE), storage_unit, &bad),
            Decision::Refuse(Refusal::Verb(9))
        );
        let mut bad = start;
        bad[0] = 2;
        assert_eq!(
            decide(STORAGE, Some(STORAGE), storage_unit, &bad),
            Decision::Refuse(Refusal::Version(2))
        );
        assert_eq!(
            decide(STORAGE, Some(STORAGE), storage_unit, &start[..3]),
            Decision::Refuse(Refusal::Length(3))
        );
        let mut long = start.to_vec();
        long.extend_from_slice(b"x.service");
        assert_eq!(
            decide(STORAGE, Some(STORAGE), storage_unit, &long),
            Decision::Refuse(Refusal::Length(15))
        );
    }

    fn pair() -> (OwnedFd, OwnedFd) {
        socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    }

    /// A scratch directory holding a stand-in systemctl run as `/bin/sh <script>` (no freshly written file is exec'd):
    /// it appends its arguments and `HOME` to `calls`, then runs `body`.
    fn fake(tag: &str, body: &str) -> (Vec<OsString>, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("nvstx-worker-ctl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("systemctl.sh");
        std::fs::write(
            &script,
            format!(
                "printf '%s|HOME=%s\\n' \"$*\" \"${{HOME-unset}}\" >> '{}'\n{body}\n",
                dir.join("calls").display()
            ),
        )
        .unwrap();
        (
            vec![OsString::from("/bin/sh"), script.into_os_string()],
            dir,
        )
    }

    fn calls(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("calls"))
            .map(|s| s.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// One exchange over a socketpair: the client half sends `bytes`, the helper half answers; the reply bytes read.
    fn exchange(
        bytes: &[u8],
        account: Option<u32>,
        program: &[OsString],
        timeout: Duration,
    ) -> (Reply, Option<Reply>) {
        let (client, helper) = pair();
        rustix::net::send(&client, bytes, SendFlags::empty()).unwrap();
        let sent = serve_with(helper.as_fd(), account, storage_unit, program, timeout);
        let mut buf = [0_u8; 16];
        let (n, _) = rustix::net::recv(&client, &mut buf, RecvFlags::empty()).unwrap();
        (sent, Reply::decode(&buf[..n]))
    }

    /// ALLOW: the served request runs systemctl's exact argv with a cleared environment and replies Done; a failed
    /// systemctl replies Failed with its exit code.
    #[test]
    fn allow_serve_runs_the_argv_and_replies() {
        let (program, dir) = fake("allow", "exit 0");
        for verb in [Verb::Start, Verb::Kill, Verb::Stop] {
            let (sent, got) = exchange(
                &req(verb, 1_000_000),
                Some(me()),
                &program,
                Duration::from_secs(10),
            );
            assert_eq!(sent, Reply::of(Status::Done));
            assert_eq!(got, Some(sent));
        }
        assert_eq!(
            calls(&dir),
            [
                "--no-ask-password start nvstx-worker@1000000.service|HOME=unset",
                "--no-ask-password kill --kill-whom=all --signal=SIGKILL nvstx-worker@1000000.service|HOME=unset",
                "--no-ask-password stop nvstx-worker@1000000.service|HOME=unset",
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
        let (program, dir) = fake("failed", "echo 'Access denied' >&2\nexit 4");
        let (_, got) = exchange(
            &req(Verb::Start, 1_000_000),
            Some(me()),
            &program,
            Duration::from_secs(10),
        );
        assert_eq!(
            got,
            Some(Reply {
                status: Status::Failed,
                code: 4
            })
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// DENY over the socket: another account, a slot outside the pool, a long or short request and a bad version are
    /// each answered with their refusal, and systemctl never runs.
    #[test]
    fn deny_serve_refuses_before_any_child() {
        let (program, dir) = fake("deny", "exit 0");
        let t = Duration::from_secs(10);
        let other = me().wrapping_add(1);
        let start = req(Verb::Start, 1_000_000);
        let mut long = start.to_vec();
        long.push(0);
        let mut version = start;
        version[0] = 0;
        for (bytes, account, want) in [
            (&start[..], Some(other), Status::Peer),
            (&start[..], None, Status::Unavailable),
            (
                &req(Verb::Start, 1_065_536)[..],
                Some(me()),
                Status::NotASlot,
            ),
            (&req(Verb::Kill, 0)[..], Some(me()), Status::NotASlot),
            (&long[..], Some(me()), Status::BadRequest),
            (&long[..], Some(other), Status::Peer),
            (&start[..4], Some(me()), Status::BadRequest),
            (&version[..], Some(me()), Status::BadRequest),
        ] {
            let (_, got) = exchange(bytes, account, &program, t);
            assert_eq!(got, Some(Reply::of(want)), "{bytes:?} {account:?}");
        }
        assert!(calls(&dir).is_empty(), "no child ran: {:?}", calls(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A hung systemctl is killed at the bound and answered Timeout.
    #[test]
    fn a_hung_systemctl_is_killed_and_answered_timeout() {
        let (program, dir) = fake("timeout", "exec /bin/sleep 30");
        let t = Instant::now();
        let (_, got) = exchange(
            &req(Verb::Stop, 1_000_000),
            Some(me()),
            &program,
            Duration::from_millis(200),
        );
        assert_eq!(got, Some(Reply::of(Status::Timeout)));
        assert!(t.elapsed() < Duration::from_secs(5));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The production helper runs systemctl by absolute path, within its bound.
    #[test]
    fn the_production_program_is_systemctl_by_absolute_path() {
        assert_eq!(SYSTEMCTL, "/usr/bin/systemctl");
        assert!(SYSTEMCTL_TIMEOUT < REPLY_DEADLINE);
        assert_eq!(STORAGE_SOCKET, "/run/nv-stx/worker-ctl/storage.sock");
        assert_eq!(LB_SOCKET, "/run/nv-stx/worker-ctl/lb.sock");
    }
}
