//! Qualification of the slice-3 controls, run unprivileged on the build host (SEAM-16 0.3 §3.21; design note §3.2
//! rows "seccomp", "Landlock ABI v1", "rlimits", "fd hygiene", "NO_NEW_PRIVS", "Peer identity" and T2-20). Every
//! negative case is paired with a positive case. The child runs a probe after every control and before exec, so
//! the loader and the test harness add no noise. Exec itself, the empty environment and the peer check are proven
//! by `exec_runs_worker_and_peer_check`.

use std::ffi::{CStr, CString};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::Duration;

use rustix::fs::{Mode, OFlags};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

use super::*;
use crate::sandbox::peer::{ExpectedPeer, enable_passcred, recv_with_creds};
use crate::sandbox::plan::{IMPLEMENTED, PathRule, Rlimits, WorkerPaths};
use crate::sandbox::policy::{DEFAULT_LIMITS, SandboxPolicy};
use crate::sandbox::{landlock, seccomp};

mod allowlist;
mod f82;

static PKG: OnceLock<PathBuf> = OnceLock::new();
static PKG_FILE: OnceLock<CString> = OnceLock::new();
static PKG_NEW: OnceLock<CString> = OnceLock::new();
static SCRATCH_NEW: OnceLock<CString> = OnceLock::new();
/// `<tmp>/nvstx-sbx/outside`: a file the fixture creates beside, never beneath, the rule set's two directories, so
/// the deny probe's target exists on every host (a host file such as `/etc/hostname` is absent on the BF3 card,
/// where its open was ENOENT, not EACCES: S2.7 step A, 10 November 2026).
static OUTSIDE_FILE: OnceLock<CString> = OnceLock::new();
static LEAKED: AtomicI32 = AtomicI32::new(-1);

/// One fixed tree, `<tmp>/nvstx-sbx`, reused by every run and by the child processes the tests start, so no
/// per-process directory is left behind. It is created idempotently and never removed (tests run concurrently), and
/// the only file a run creates (`scratch/new-<pid>`, one name per probing process, because concurrent test processes on
/// one host share the tree) is deleted by the probe that creates it.
fn dirs() -> &'static PathBuf {
    PKG.get_or_init(|| {
        let base = std::env::temp_dir().join("nvstx-sbx");
        let pkg = base.join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::create_dir_all(base.join("scratch")).unwrap();
        if !pkg.join("file").exists() {
            std::fs::write(pkg.join("file"), b"package").unwrap();
        }
        if !base.join("outside").exists() {
            std::fs::write(base.join("outside"), b"outside the rule set").unwrap();
        }
        let c = |p: PathBuf| CString::new(p.into_os_string().into_encoded_bytes()).unwrap();
        OUTSIDE_FILE.set(c(base.join("outside"))).unwrap();
        PKG_FILE.set(c(pkg.join("file"))).unwrap();
        PKG_NEW.set(c(pkg.join("new"))).unwrap();
        SCRATCH_NEW
            .set(c(base.join("scratch").join("new")))
            .unwrap();
        base
    })
}

fn sandbox_rules() -> Vec<PathRule> {
    let base = dirs();
    vec![
        PathRule {
            path: base.join("pkg"),
            access: landlock::access(crate::sandbox::policy::LandlockRule::PackageReadExecute),
        },
        PathRule {
            path: base.join("scratch"),
            access: landlock::access(crate::sandbox::policy::LandlockRule::ScratchReadWrite),
        },
    ]
}

/// A plan with only implemented controls (test-only; release code cannot build one). Its seccomp program has the
/// production kill list and clone rules over a default-ALLOW, so the kill list is qualified on its own.
fn plan(controls: &[Control], probe: Option<fn() -> i32>) -> SpawnPlan {
    let mut sc = SandboxPolicy::for_worker(DEFAULT_LIMITS).seccomp;
    sc.default_kill_process = false;
    SpawnPlan {
        controls: controls.iter().copied().collect(),
        clone_flags: libc::CLONE_PIDFD as u64,
        seccomp: seccomp::compile(&sc).unwrap(),
        landlock: sandbox_rules(),
        rlimits: Rlimits {
            nofile: 64,
            memlock: 0,
            core: 0,
        },
        argv: vec![CString::new("worker").unwrap()],
        exec_deadline: EXEC_DEADLINE,
        in_unit: false,
        probe,
        fault: None,
        stall: None,
    }
}

fn exe() -> OwnedFd {
    OwnedFd::from(File::open(std::env::current_exe().unwrap()).unwrap())
}

fn pair() -> (UnixDatagram, OwnedFd) {
    let (a, b) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    (UnixDatagram::from(a), b)
}

fn run(p: &SpawnPlan) -> WorkerExit {
    let (_broker, w) = pair();
    let child = spawn(p, &exe(), w).unwrap();
    child.wait().unwrap()
}

/// One raw syscall with integer arguments only (pointer arguments are 0); returns the result and errno.
fn probe_syscall(nr: c_long, a0: c_long, a1: c_long) -> (c_long, i32) {
    // SAFETY: ownership: no resource is passed or taken; the syscalls probed here either take integer arguments
    // or get null pointers, which the kernel rejects with EFAULT (or seccomp kills first). bounds: no memory is
    // passed. aliasing: none. lifetime: n/a.
    let r = unsafe { libc::syscall(nr, a0, a1, 0, 0, 0) };
    (r, errno())
}

macro_rules! killed_probe {
    ($name:ident, $nr:expr, $a0:expr) => {
        fn $name() -> i32 {
            probe_syscall($nr, $a0, 0);
            0 // reached only if the filter let the syscall through
        }
    };
}

killed_probe!(p_ptrace, libc::SYS_ptrace, 0);
killed_probe!(p_mount, libc::SYS_mount, 0);
killed_probe!(p_bpf, libc::SYS_bpf, 0);
killed_probe!(p_keyctl, libc::SYS_keyctl, 0);
killed_probe!(p_setns, libc::SYS_setns, -1);
killed_probe!(p_io_uring, libc::SYS_io_uring_setup, 0);
killed_probe!(
    p_unshare_user,
    libc::SYS_unshare,
    libc::CLONE_NEWUSER as c_long
);
killed_probe!(p_clone_newns, libc::SYS_clone, libc::CLONE_NEWNS as c_long);

fn p_ok() -> i32 {
    // a permitted syscall, then a clean exit (exit_group): both pass the filter
    i32::from(rustix::process::getpid().as_raw_nonzero().get() <= 0)
}

fn p_clone3_enosys() -> i32 {
    let (r, e) = probe_syscall(libc::SYS_clone3, 0, 0);
    i32::from(!(r == -1 && e == libc::ENOSYS))
}

fn open_errno(path: &CStr, flags: OFlags) -> i32 {
    match rustix::fs::open(path, flags | OFlags::CLOEXEC, Mode::from_raw_mode(0o600)) {
        Ok(_) => 0,
        Err(e) => e.raw_os_error(),
    }
}

fn p_landlock() -> i32 {
    let (Some(file), Some(new), Some(scratch), Some(outside)) = (
        PKG_FILE.get(),
        PKG_NEW.get(),
        SCRATCH_NEW.get(),
        OUTSIDE_FILE.get(),
    ) else {
        return 100;
    };
    // one scratch file per probing process. The tree is shared by every test process on the host, and with one fixed
    // name a concurrent run could unlink this run's file between its create and its unlink, so the unlink below failed
    // (exit 16; train-20261103T011238Z, reproduced 12 of 80 under 8 concurrent processes, 0 of 16 sequentially).
    // The name is built on this stack, never the heap: the probe runs in the clone3 child before exec, a copy of one
    // thread of the multi-threaded test process with no fork handlers run, so a malloc lock another thread held at the
    // clone stays held, and an allocation here can block forever (a heap-built name hung this test twice after #532).
    let mut buf = [0u8; 512];
    let pid = rustix::process::getpid()
        .as_raw_nonzero()
        .get()
        .unsigned_abs();
    let Some(scratch) = pid_suffixed(&mut buf, scratch.to_bytes(), pid) else {
        return 100;
    };
    let mut bad = 0;
    // denied: an existing file outside the rule set (EACCES only: a missing file's ENOENT never passes), and writing
    // into the read-only package
    if open_errno(outside, OFlags::RDONLY) != libc::EACCES {
        bad |= 1;
    }
    if open_errno(new, OFlags::CREATE | OFlags::WRONLY) != libc::EACCES {
        bad |= 2;
    }
    // allowed: reading the package and writing scratch
    if open_errno(file, OFlags::RDONLY) != 0 {
        bad |= 4;
    }
    if open_errno(scratch, OFlags::CREATE | OFlags::WRONLY) != 0 {
        bad |= 8;
    }
    // per-run cleanup of the one file this probe creates (REMOVE_FILE is granted beneath scratch)
    if rustix::fs::unlink(scratch).is_err() {
        bad |= 16;
    }
    bad
}

/// `<base>-<pid>` and a NUL, written into `buf` without allocating, so a probe may call it in the clone3 child.
fn pid_suffixed<'a>(buf: &'a mut [u8], base: &[u8], pid: u32) -> Option<&'a CStr> {
    let mut digits = [0u8; 10];
    let mut n = pid;
    let mut k = 0;
    loop {
        digits[k] = b'0' + (n % 10) as u8;
        n /= 10;
        k += 1;
        if n == 0 {
            break;
        }
    }
    let len = base.len() + 1 + k + 1;
    if len > buf.len() {
        return None;
    }
    buf[..base.len()].copy_from_slice(base);
    buf[base.len()] = b'-';
    for (dst, d) in buf[base.len() + 1..base.len() + 1 + k]
        .iter_mut()
        .zip(digits[..k].iter().rev())
    {
        *dst = *d;
    }
    buf[len - 1] = 0;
    CStr::from_bytes_with_nul(&buf[..len]).ok()
}

/// The pid-suffixed scratch name is exact, NUL-terminated and refused when it does not fit.
#[test]
fn pid_suffixed_names_without_allocating() {
    let mut buf = [0u8; 64];
    assert_eq!(
        pid_suffixed(&mut buf, b"/tmp/nvstx-sbx/scratch/new", 4_194_304).map(CStr::to_bytes),
        Some(&b"/tmp/nvstx-sbx/scratch/new-4194304"[..])
    );
    assert_eq!(
        pid_suffixed(&mut buf, b"x", 0).map(CStr::to_bytes),
        Some(&b"x-0"[..])
    );
    assert_eq!(
        pid_suffixed(&mut buf, b"x", u32::MAX).map(CStr::to_bytes),
        Some(&b"x-4294967295"[..])
    );
    let mut small = [0u8; 4];
    assert_eq!(
        pid_suffixed(&mut small, b"x", 12),
        None,
        "x-12 plus NUL is 5 bytes"
    );
}

/// The probes run in the clone3 child before exec, where an allocation can deadlock on a lock another thread held
/// at the clone (a copy of one thread, with no fork handlers). This guard refuses a heap-allocating construct in the
/// source of the child-run code of this file and `spawn.rs`; that code needs only precomputed `CString`s and stack
/// buffers. The code is computed, never listed by hand:
/// - an item is a column-0 `fn` (after any of `pub`, `pub(crate)`, `pub(super)`, `unsafe`, `const`), `static`, `const`
///   or `macro_rules!`, up to the next column-0 line that is not `}` or `)`;
/// - the roots are `child_main`, every `p_` item, every `fn name() -> i32` (the probe type of `SpawnPlan::probe`) and
///   every macro invoked at column 0 (it generates items: `killed_probe!` generates eight probes);
/// - an item is reached when a reached item names it outside a `//` comment, called or as a value, but not as a
///   method or a field, until nothing new is reached.
///
/// It does not read other files (`plan.rs`, the `tests/` modules) or code outside the crate (std, rustix, libc). It
/// fails unless it reached `child_main`, all nine `p_` probes and one known edge of each kind (the generating macro,
/// a helper here, a helper in `spawn.rs`), so a broken scan cannot pass vacuously.
#[test]
fn probes_do_not_allocate_after_clone() {
    fn ident(s: &str) -> &str {
        s.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("")
    }
    // (kind, name, source of the item)
    let mut items: Vec<(&str, &str, &str)> = Vec::new();
    let mut top_macros: Vec<&str> = Vec::new();
    for src in [include_str!("tests.rs"), include_str!("../spawn.rs")] {
        let mut lines: Vec<(usize, &str)> = Vec::new();
        let mut offset = 0;
        for line in src.split_inclusive('\n') {
            lines.push((offset, line));
            offset += line.len();
        }
        for (i, &(at, line)) in lines.iter().enumerate() {
            let mut rest = line;
            let found = loop {
                if let Some(r) = rest.strip_prefix("fn ") {
                    break Some(("fn", r));
                }
                if let Some(r) = rest.strip_prefix("macro_rules! ") {
                    break Some(("macro_rules!", r));
                }
                if let Some(r) = rest.strip_prefix("static ") {
                    break Some(("static", r.strip_prefix("mut ").unwrap_or(r)));
                }
                if let Some(r) = rest.strip_prefix("const ")
                    && !r.starts_with("fn ")
                    && !r.starts_with("unsafe ")
                {
                    break Some(("const", r));
                }
                match ["pub ", "pub(crate) ", "pub(super) ", "unsafe ", "const "]
                    .iter()
                    .find(|p| rest.starts_with(**p))
                {
                    Some(p) => rest = &rest[p.len()..],
                    None => break None,
                }
            };
            if let Some((kind, r)) = found {
                let end = lines[i + 1..]
                    .iter()
                    .find(|(_, l)| {
                        !l.trim_end().is_empty() && !l.starts_with([' ', '\t', '}', ')'])
                    })
                    .map_or(src.len(), |&(o, _)| o);
                items.push((kind, ident(r), &src[at..end]));
            }
            let name = ident(line);
            if !name.is_empty() && line[name.len()..].starts_with("!(") {
                top_macros.push(name);
            }
        }
    }
    assert!(
        items.iter().all(|it| !it.1.is_empty()),
        "harness: an item without a name"
    );
    // `name` as a whole identifier outside a `//` comment, never after a `.` (a method or a field)
    let refs = |body: &str, name: &str| {
        body.lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .any(|code| {
                code.match_indices(name).any(|(i, _)| {
                    let before = code[..i].chars().next_back();
                    let after = code[i + name.len()..].chars().next();
                    !before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.')
                        && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
                })
            })
    };
    let mut reached: Vec<&str> = vec!["child_main"];
    for &(kind, name, body) in &items {
        let probe_type = kind == "fn"
            && body
                .lines()
                .next()
                .is_some_and(|l| l.contains(&format!("fn {name}() -> i32")));
        let generator = kind == "macro_rules!" && top_macros.contains(&name);
        if (name.starts_with("p_") || probe_type || generator) && !reached.contains(&name) {
            reached.push(name);
        }
    }
    let mut next = 0;
    while next < reached.len() {
        let caller = reached[next];
        next += 1;
        for (_, _, body) in items.iter().filter(|it| it.1 == caller) {
            for &(_, callee, _) in &items {
                if !reached.contains(&callee) && refs(body, callee) {
                    reached.push(callee);
                }
            }
        }
    }
    let probes = items
        .iter()
        .filter(|it| it.0 == "fn" && it.1.starts_with("p_"))
        .count();
    assert!(
        probes >= 9,
        "harness: found {probes} probes, expected the nine"
    );
    for anchor in [
        "child_main",
        "killed_probe",
        "probe_syscall",
        "sys_execveat",
    ] {
        assert!(
            items.iter().any(|it| it.1 == anchor) && reached.contains(&anchor),
            "harness: the child code scan did not reach {anchor}"
        );
    }
    for (kind, name, body) in items.iter().filter(|it| reached.contains(&it.1)) {
        let name = if name.starts_with("p_") {
            format!("probe {name}")
        } else {
            format!("{kind} {name}")
        };
        for banned in [
            "format!(",
            "CString::new",
            "to_string",
            "to_owned",
            "to_vec",
            "vec!",
            "Vec::",
            "String::",
            "Box::new",
            // the other common allocating constructs (nv-stx's #557 advisory, in SEAM-16 0.22)
            "collect",
            "PathBuf",
            "to_path_buf",
            ".join(",
            "Arc::new",
            "Rc::new",
            "BTreeMap",
            "HashMap",
            // conversions and growth that allocate on a String or Vec (check-security L1 on SEAM-16 0.22)
            ".into()",
            "push(",
            "extend",
            // a panic formats and boxes its payload, a print locks stdout and may grow its buffer, and the rest copy
            // (check-your-work L1 on SEAM-16 0.22)
            "unwrap(",
            "expect(",
            "panic!",
            "assert",
            "unreachable!",
            "todo",
            "print!",
            "println!",
            "eprint",
            "dbg!",
            ".clone()",
            "Box::from",
            "CString::from",
            "into_owned",
        ] {
            assert!(
                !body.contains(banned),
                "{name} uses `{banned}` after clone3"
            );
        }
    }
}

fn p_limits_and_fds() -> i32 {
    let mut bad = 0;
    let lim = |r| rustix::process::getrlimit(r);
    let n = lim(Resource::Nofile);
    if (n.current, n.maximum) != (Some(64), Some(64)) {
        bad |= 1;
    }
    if lim(Resource::Memlock).current != Some(0) || lim(Resource::Core).current != Some(0) {
        bad |= 2;
    }
    // the post-exec table: /dev/null on 0-2, the socket on 3, nothing else
    for fd in 0..=3 {
        if probe_syscall(libc::SYS_fcntl, fd, libc::F_GETFD as c_long).0 < 0 {
            bad |= 4;
        }
    }
    for fd in 4..1024 {
        let (r, e) = probe_syscall(libc::SYS_fcntl, fd, libc::F_GETFD as c_long);
        if r >= 0 || e != libc::EBADF {
            bad |= 8;
        }
    }
    let leaked = LEAKED.load(Ordering::Relaxed);
    if !(4..1024).contains(&leaked) {
        bad |= 16; // the leak fixture must be in the checked range
    }
    // the 65th fd fails: dup until EMFILE, the highest fd is 63
    let mut highest = -1;
    loop {
        let (r, e) = probe_syscall(libc::SYS_dup, 0, 0);
        if r < 0 {
            if e != libc::EMFILE {
                bad |= 32;
            }
            break;
        }
        highest = r;
    }
    if highest != 63 {
        bad |= 64;
    }
    bad
}

fn p_nnp() -> i32 {
    i32::from(!matches!(rustix::thread::no_new_privs(), Ok(true)))
}

fn p_sleep() -> i32 {
    let _ = rustix::thread::nanosleep(&rustix::thread::Timespec {
        tv_sec: 10,
        tv_nsec: 0,
    });
    0
}

/// i386 `getpid` (number 20) through the 32-bit `int 0x80` entry. 0 when the syscall ran (it returned a pid), 1 when
/// it returned an error. The seccomp filter sees `AUDIT_ARCH_I386` here; without the arch check its number 20 would be
/// read as x86_64 `writev`.
#[cfg(target_arch = "x86_64")]
fn p_int80_getpid() -> i32 {
    let ret: i32;
    // SAFETY: ownership: no resource is passed or returned, i386 getpid takes no arguments. bounds: no memory is
    // read or written by the call. aliasing: only eax is an operand; r8-r11, which the compat entry may clear, are
    // declared clobbered, and no Rust value lives in them. lifetime: nothing outlives the instruction.
    unsafe {
        std::arch::asm!(
            "int 0x80",
            inlateout("eax") 20i32 => ret,
            out("r8") _, out("r9") _, out("r10") _, out("r11") _,
            options(nostack),
        );
    }
    i32::from(ret <= 0)
}

/// `getpid` with the x32 bit (bit 30) set. Not killed: ENOSYS on a kernel without x32, a pid on one with it.
#[cfg(target_arch = "x86_64")]
fn p_x32_getpid() -> i32 {
    let (r, e) = probe_syscall(libc::SYS_getpid | 0x4000_0000, 0, 0);
    i32::from(!(r > 0 || (r == -1 && e == libc::ENOSYS)))
}

/// `0 <outer uid> 1`, built by the parent before the spawn (the child does not allocate).
static UID_MAP_LINE: OnceLock<Vec<u8>> = OnceLock::new();

/// What an unprivileged process gets from a new user namespace on this kernel, as the exit code: 0 mapped and uid 0
/// inside; 64 + errno the uid_map write was refused (the AppArmor userns restriction gives EPERM); 128 + errno
/// `unshare(CLONE_NEWUSER)` was refused; 40 the map was written but did not take effect (an anomaly).
fn p_userns() -> i32 {
    let Some(line) = UID_MAP_LINE.get() else {
        return 41;
    };
    let (r, e) = probe_syscall(libc::SYS_unshare, libc::CLONE_NEWUSER as c_long, 0);
    if r != 0 {
        return 128 + e.min(127);
    }
    let fd = match rustix::fs::open(
        c"/proc/self/uid_map",
        OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(e) => return 64 + e.raw_os_error().min(63),
    };
    if let Err(e) = rustix::io::write(&fd, line) {
        return 64 + e.raw_os_error().min(63);
    }
    if rustix::process::getuid().is_root() {
        0
    } else {
        40
    }
}

/// The user-namespace probe outcome in words, for the facts file.
fn userns_outcome(exit: WorkerExit) -> String {
    match exit {
        WorkerExit::Exited(0) => "mapped (uid 0 inside)".into(),
        WorkerExit::Exited(c) if (64..128).contains(&c) => {
            format!("unshare ok, uid_map write refused errno {}", c - 64)
        }
        WorkerExit::Exited(c) if c >= 128 => format!("unshare refused errno {}", c - 128),
        other => format!("anomaly {other:?}"),
    }
}

/// The Landlock ABI version of this kernel (`landlock_create_ruleset(NULL, 0, VERSION)`), or the negative errno.
fn landlock_abi() -> i64 {
    // SAFETY: ownership: no resource is passed; the VERSION query returns an integer and creates no fd. bounds: the
    // attribute pointer is null with size 0, which the VERSION flag requires. aliasing: none. lifetime: n/a.
    let r = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            1u32, // LANDLOCK_CREATE_RULESET_VERSION
        )
    };
    if r < 0 { -i64::from(errno()) } else { r }
}

/// A one-line file (or "absent"), trimmed.
fn read_line(path: &str) -> String {
    std::fs::read_to_string(path)
        .map_or_else(|_| "absent".into(), |s| s.trim().replace('\n', " | "))
}

#[test]
fn seccomp_kill_list_runtime() {
    type Probe = fn() -> i32;
    let killed: [(&str, Probe); 8] = [
        ("ptrace", p_ptrace),
        ("mount", p_mount),
        ("bpf", p_bpf),
        ("keyctl", p_keyctl),
        ("setns", p_setns),
        ("io_uring_setup", p_io_uring),
        ("unshare(CLONE_NEWUSER)", p_unshare_user),
        ("clone(CLONE_NEWNS)", p_clone_newns),
    ];
    for (name, probe) in killed {
        assert_eq!(
            run(&plan(&IMPLEMENTED, Some(probe))),
            WorkerExit::Signaled(libc::SIGSYS),
            "{name}"
        );
    }
    assert_eq!(
        run(&plan(&IMPLEMENTED, Some(p_clone3_enosys))),
        WorkerExit::Exited(0),
        "clone3 gets ENOSYS"
    );
    // paired positive: the same confinement lets permitted syscalls run
    assert_eq!(run(&plan(&IMPLEMENTED, Some(p_ok))), WorkerExit::Exited(0));
}

#[test]
fn landlock_denies_outside_paths() {
    // 0 = every denied case was denied and every allowed case allowed
    assert_eq!(
        run(&plan(&IMPLEMENTED, Some(p_landlock))),
        WorkerExit::Exited(0)
    );
    // falsification: without the Landlock control the same probe sees the outside paths
    let open = plan(
        &[
            Control::Rlimits,
            Control::NoNewPrivs,
            Control::FdHygiene,
            Control::ParentDeath,
        ],
        Some(p_landlock),
    );
    let falsified = run(&open);
    // the unconfined probe really created pkg/new: remove it, so the shared tree keeps only pkg/file
    let _ = std::fs::remove_file(dirs().join("pkg").join("new"));
    // exactly the two denied cases flip (bits 1 and 2), and every allowed case still holds
    assert_eq!(falsified, WorkerExit::Exited(3));
    // the deny target exists and is readable outside the sandbox, so the sandboxed EACCES is Landlock's
    assert!(std::fs::File::open(dirs().join("outside")).is_ok());
}

#[test]
fn rlimits_and_fd_hygiene() {
    // a non-CLOEXEC fd in the parent must not reach the worker
    // fd 200 or higher, so it is inside the checked range, with CLOEXEC cleared
    let leak = rustix::io::fcntl_dupfd_cloexec(std::io::stdin().as_fd(), 200).unwrap();
    rustix::io::fcntl_setfd(&leak, rustix::io::FdFlags::empty()).unwrap();
    LEAKED.store(leak.as_raw_fd(), Ordering::Relaxed);
    let r = run(&plan(&IMPLEMENTED, Some(p_limits_and_fds)));
    drop(leak);
    assert_eq!(r, WorkerExit::Exited(0));
}

#[test]
fn no_new_privs_set() {
    assert_eq!(run(&plan(&IMPLEMENTED, Some(p_nnp))), WorkerExit::Exited(0));
}

const SPAWNER_TEST: &str = "sandbox::spawn::tests::pdeath_spawner";

/// Runs as a real test (doing nothing) and, started by `pdeathsig_kills_orphan`, as a broker stand-in: it spawns a
/// worker that sleeps 10 s, prints its pid, waits for one line on stdin, then exits with the worker still asleep.
#[test]
fn pdeath_spawner() {
    let args: Vec<String> = std::env::args().collect();
    if !(args.iter().any(|a| a == "--exact") && args.iter().any(|a| a == SPAWNER_TEST)) {
        return;
    }
    let (_b, w) = pair();
    let child = spawn(&plan(&IMPLEMENTED, Some(p_sleep)), &exe(), w).unwrap();
    // the parent test reads this line from the spawner's stdout pipe
    let line = format!("worker-pid={}\n", child.pid());
    std::io::Write::write_all(&mut std::io::stdout(), line.as_bytes()).unwrap();
    std::io::Write::flush(&mut std::io::stdout()).unwrap();
    let mut go = String::new();
    std::io::stdin().read_line(&mut go).unwrap();
}

/// Whether the process behind `pidfd` ends within `ms` milliseconds.
fn ends_within(pidfd: &OwnedFd, ms: i32) -> bool {
    let mut fds = [rustix::event::PollFd::new(
        pidfd,
        rustix::event::PollFlags::IN,
    )];
    let t = rustix::event::Timespec {
        tv_sec: i64::from(ms / 1000),
        tv_nsec: i64::from(ms % 1000) * 1_000_000,
    };
    matches!(rustix::event::poll(&mut fds, Some(&t)), Ok(n) if n > 0)
}

/// Starts the spawner process and returns it with a pidfd of its worker.
fn start_spawner() -> (std::process::Child, Option<OwnedFd>) {
    use std::io::BufRead;
    let mut sp = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            SPAWNER_TEST,
            "--test-threads=1",
            "--nocapture",
            "--quiet",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(sp.stdout.take().unwrap()).lines();
    let pid = lines
        .by_ref()
        .map_while(Result::ok)
        .find_map(|l| {
            l.strip_prefix("worker-pid=")
                .map(|p| p.parse::<i32>().unwrap())
        })
        .expect("the spawner reports its worker");
    // keep reading the spawner's remaining output, so it never writes to a closed pipe
    thread::spawn(move || lines.for_each(drop));
    let pidfd = Pid::from_raw(pid)
        .and_then(|p| rustix::process::pidfd_open(p, rustix::process::PidfdFlags::empty()).ok());
    (sp, pidfd)
}

#[test]
fn pdeathsig_kills_orphan() {
    let (mut sp, pidfd) = start_spawner();
    let fd = pidfd.expect("the worker exists while its broker lives");
    // positive: while its broker stays alive, the worker stays alive
    assert!(
        !ends_within(&fd, 500),
        "the worker died with its broker alive"
    );
    // release the broker stand-in: it exits, and its worker (asleep for 10 s) must end within 3 s
    std::io::Write::write_all(sp.stdin.as_mut().unwrap(), b"go\n").unwrap();
    assert!(sp.wait().unwrap().success());
    assert!(ends_within(&fd, 3000), "the worker outlived its broker");
}

/// Runs `spawn` on a helper thread; returns its result and how long it took, or `None` if it did not return within
/// `watchdog` (so an unbounded wait fails the test instead of hanging it).
fn spawn_with_watchdog(
    p: SpawnPlan,
    watchdog: Duration,
) -> Option<(Result<WorkerExit, SpawnError>, Duration)> {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let (_b, w) = pair();
        let t0 = Instant::now();
        let r = spawn(&p, &exe(), w);
        let took = t0.elapsed();
        // a spawned worker is waited for here, on the thread that created it
        let _ = tx.send((
            r.and_then(|c| c.wait().map_err(|e| SpawnError::Setup(e.kind()))),
            took,
        ));
    });
    rx.recv_timeout(watchdog).ok()
}

#[test]
fn stalled_child_times_out_and_is_reaped() {
    // negative half: the child sleeps 30 s before exec; spawn must give up at its 300 ms deadline
    let mut p = plan(&IMPLEMENTED, Some(p_ok));
    p.exec_deadline = Duration::from_millis(300);
    p.stall = Some(Duration::from_secs(30));
    let (r, took) = spawn_with_watchdog(p, Duration::from_secs(10))
        .expect("spawn did not return: the exec wait is unbounded");
    let pid = match r {
        Err(SpawnError::ExecTimeout { pid }) => pid,
        other => panic!("expected ExecTimeout, got {other:?}"),
    };
    assert!(
        took >= Duration::from_millis(300),
        "returned before the deadline: {took:?}"
    );
    assert!(took < Duration::from_secs(10), "took {took:?}");
    // killed and reaped: no process and no zombie left
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "the stalled child {pid} was not reaped"
    );
}

#[test]
fn normal_spawn_meets_a_short_deadline() {
    // positive half: the same short deadline does not break a healthy spawn
    let mut p = plan(&IMPLEMENTED, Some(p_ok));
    p.exec_deadline = Duration::from_millis(300);
    let (r, _) = spawn_with_watchdog(p, Duration::from_secs(10)).expect("spawn did not return");
    assert_eq!(r, Ok(WorkerExit::Exited(0)));
}

/// A stalled sibling never delays a healthy spawn (the D14 64-thread failure of the test above). A child cloned while
/// another spawn's exec-status pipe is open in this process holds a copy until its own exec; a child that stalls
/// before exec would hold it until its deadline kills it, and the healthy spawn would see no EOF and time out. DENY:
/// over 3 s of healthy spawns (500 ms deadline) beside stalled siblings (1 s deadline, 30 s stall), no healthy spawn
/// times out. PRESERVE: every healthy spawn exits 0, and every stalled sibling still times out.
#[test]
fn a_stalled_sibling_never_delays_a_healthy_spawn() {
    use std::sync::{Arc, atomic::AtomicBool};
    let stop = Arc::new(AtomicBool::new(false));
    let stallers: Vec<_> = (0..4)
        .map(|_| {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let mut p = plan(&IMPLEMENTED, Some(p_ok));
                    p.exec_deadline = Duration::from_millis(1000);
                    p.stall = Some(Duration::from_secs(30));
                    let (_b, w) = pair();
                    let r = spawn(&p, &exe(), w);
                    assert!(
                        matches!(r, Err(SpawnError::ExecTimeout { .. })),
                        "a stalled sibling: {:?}",
                        r.err()
                    );
                }
            })
        })
        .collect();
    let healthy: Vec<_> = (0..8)
        .map(|_| {
            thread::spawn(|| {
                let (mut ok, mut late) = (0u32, 0u32);
                let end = Instant::now() + Duration::from_secs(3);
                while Instant::now() < end {
                    let mut p = plan(&IMPLEMENTED, Some(p_ok));
                    p.exec_deadline = Duration::from_millis(500);
                    let (_b, w) = pair();
                    match spawn(&p, &exe(), w) {
                        Ok(c) => {
                            assert_eq!(c.wait().map_err(|e| e.kind()), Ok(WorkerExit::Exited(0)));
                            ok += 1;
                        }
                        Err(SpawnError::ExecTimeout { .. }) => late += 1,
                        Err(e) => panic!("a healthy spawn: {e:?}"),
                    }
                }
                (ok, late)
            })
        })
        .collect();
    let (ok, late) = healthy
        .into_iter()
        .map(|h| h.join().unwrap())
        .fold((0, 0), |(a, b), (c, d)| (a + c, b + d));
    stop.store(true, Ordering::Relaxed);
    for s in stallers {
        s.join().unwrap();
    }
    assert!(ok > 0, "no healthy spawn ran");
    assert_eq!(
        late,
        0,
        "{late} of {} healthy spawns timed out beside stalled siblings",
        ok + late
    );
}

#[test]
fn landlock_unavailable_is_fail_closed() {
    let mut p = plan(&IMPLEMENTED, Some(p_ok));
    p.fault = Some(Stage::Landlock);
    let (_b, w) = pair();
    assert_eq!(
        spawn(&p, &exe(), w).err(),
        Some(SpawnError::ControlFailed {
            stage: Stage::Landlock,
            errno: libc::ENOSYS
        })
    );
    // paired positive: the same plan without the fault spawns
    assert_eq!(run(&plan(&IMPLEMENTED, Some(p_ok))), WorkerExit::Exited(0));
}

#[test]
fn required_seccomp_without_program_is_refused() {
    let mut p = plan(&IMPLEMENTED, Some(p_ok));
    p.seccomp.clear();
    let (_b, w) = pair();
    assert_eq!(
        spawn(&p, &exe(), w).err(),
        Some(SpawnError::ControlFailed {
            stage: Stage::Seccomp,
            errno: libc::EINVAL
        })
    );
    // paired positive: with its program the same plan spawns
    assert_eq!(run(&plan(&IMPLEMENTED, Some(p_ok))), WorkerExit::Exited(0));
}

#[test]
fn spawn_always_keeps_a_pidfd() {
    // a plan whose flags lack CLONE_PIDFD still yields a handle the broker can wait on
    let mut p = plan(&IMPLEMENTED, Some(p_ok));
    p.clone_flags = 0;
    assert_eq!(run(&p), WorkerExit::Exited(0));
}

#[test]
fn production_plan_is_refused() {
    let base = dirs();
    let paths = WorkerPaths {
        package: base.join("pkg"),
        libraries: vec![PathBuf::from("/usr/lib")],
        scratch: base.join("scratch"),
    };
    let p =
        SpawnPlan::from_policy(&SandboxPolicy::for_worker(DEFAULT_LIMITS), &paths, "w").unwrap();
    let (_b, w) = pair();
    assert_eq!(
        spawn(&p, &exe(), w).err(),
        Some(SpawnError::NotImplemented(vec![
            Control::Namespaces,
            Control::Mounts,
            Control::UidMap,
            Control::Cgroup
        ]))
    );
    // paired positive: a plan of implemented controls spawns
    assert_eq!(run(&plan(&IMPLEMENTED, Some(p_ok))), WorkerExit::Exited(0));
}

const CHILD_TEST: &str = "sandbox::spawn::tests::exec_child";

/// Runs as a real test (doing nothing) and, exec'd by `exec_runs_worker_and_peer_check`, as the worker.
#[test]
fn exec_child() {
    let args: Vec<String> = std::env::args().collect();
    // cargo-nextest runs every test as `<binary> --exact <name>` too, with `NEXTEST` set; the real child is exec'd
    // with an empty environment, so `NEXTEST` tells the test runner's call from the spawned worker's
    if !(args.iter().any(|a| a == "--exact") && args.iter().any(|a| a == CHILD_TEST))
        || std::env::var_os("NEXTEST").is_some()
    {
        return;
    }
    // after the real exec: fd 3 (not CLOEXEC) is open, fds 4 and 5 (CLOEXEC) are gone
    let closed = |fd| {
        let (r, e) = probe_syscall(libc::SYS_fcntl, fd, libc::F_GETFD as c_long);
        r < 0 && e == libc::EBADF
    };
    let fds_ok = !closed(3) && closed(4) && closed(5);
    let sock = adopt_fd3();
    let msg: &[u8] = match (std::env::vars_os().next().is_none(), fds_ok) {
        (true, true) => b"hello",
        (false, _) => b"hello-with-environment",
        (true, false) => b"hello-fds",
    };
    sock.send(msg).unwrap();
}

fn adopt_fd3() -> UnixDatagram {
    // SAFETY: ownership: in the exec'd child, fd 3 is the worker end that `spawn` placed there, and nothing else
    // in this process owns it. bounds: fd 3 is open (the spawner dup3'd it). aliasing: this is the only owner.
    // lifetime: the socket closes it once at drop.
    UnixDatagram::from(unsafe { OwnedFd::from_raw_fd(3) })
}

#[test]
fn exec_runs_worker_and_peer_check() {
    let (broker, w) = pair();
    enable_passcred(&broker).unwrap();
    // a child that never reports must fail the test, not hang it
    broker
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let impostor = w.try_clone().unwrap();
    let mut p = plan(
        &[
            Control::Seccomp,
            Control::Rlimits,
            Control::NoNewPrivs,
            Control::FdHygiene,
            Control::ParentDeath,
        ],
        None,
    );
    let me = std::env::current_exe().unwrap();
    p.argv = [
        me.to_str().unwrap(),
        "--exact",
        CHILD_TEST,
        "--test-threads=1",
        "--quiet",
    ]
    .iter()
    .map(|a| CString::new(*a).unwrap())
    .collect();
    let child = spawn(&p, &exe(), w).unwrap();
    // another process (this one) sends on the worker end
    UnixDatagram::from(impostor).send(b"impostor").unwrap();
    let expected = ExpectedPeer {
        pid: child.pid(),
        uid: rustix::process::getuid().as_raw(),
    };
    let mut seen = Vec::new();
    for _ in 0..2 {
        let mut buf = [0u8; 64];
        let (n, creds) = recv_with_creds(&broker, &mut buf).unwrap();
        seen.push((buf[..n].to_vec(), expected.matches(creds)));
    }
    seen.sort();
    // the spawned worker's own message is accepted, with an empty environment; the impostor's is refused
    assert_eq!(
        seen,
        vec![(b"hello".to_vec(), true), (b"impostor".to_vec(), false)]
    );
    assert_eq!(child.wait().unwrap(), WorkerExit::Exited(0));
    let _ = Duration::ZERO;
}

/// The plan of the slice-3 controls without seccomp: the unconfined half of each arch-bypass pair.
#[cfg(target_arch = "x86_64")]
fn without_seccomp(probe: fn() -> i32) -> SpawnPlan {
    let controls: Vec<Control> = IMPLEMENTED
        .into_iter()
        .filter(|c| *c != Control::Seccomp)
        .collect();
    plan(&controls, Some(probe))
}

/// D35 R-I (x86_64 is a deployment target): the 32-bit `int 0x80` entry cannot bypass the filter. The filter's first
/// rule kills any `AUDIT_ARCH` other than x86_64; this proves it on a real kernel, not only in `seccomp.rs`'s BPF
/// interpreter. It can fail: the test plan's filter is the production kill list over a default-ALLOW, so without the
/// arch rule i386 getpid (20) would be read as x86_64 `writev` and allowed.
#[cfg(target_arch = "x86_64")]
#[test]
fn seccomp_kills_the_i386_entry() {
    let unconfined = run(&without_seccomp(p_int80_getpid));
    let confined = run(&plan(&IMPLEMENTED, Some(p_int80_getpid)));
    if unconfined == WorkerExit::Signaled(libc::SIGSEGV) {
        // a kernel without ia32 emulation faults `int 0x80` before any syscall entry: the confined run cannot be a
        // success either, but this host cannot show the filter's arch rule at work (NO DATA for the kill half; the
        // facts file's compat_config line records the kernel's ia32 setting)
        assert_ne!(confined, WorkerExit::Exited(0));
        return;
    }
    // paired positive: unconfined, the i386 syscall really runs
    assert_eq!(unconfined, WorkerExit::Exited(0), "unconfined int 0x80");
    assert_eq!(
        confined,
        WorkerExit::Signaled(libc::SIGSYS),
        "confined int 0x80"
    );
}

/// D35 R-I: an x32 syscall number (x86_64 audit arch, bit 30 set) is killed, not looked up in the x86_64 table.
#[cfg(target_arch = "x86_64")]
#[test]
fn seccomp_kills_x32_numbers() {
    // paired positive: unconfined, the call reaches the kernel (ENOSYS without x32 support, a pid with it)
    assert_eq!(
        run(&without_seccomp(p_x32_getpid)),
        WorkerExit::Exited(0),
        "unconfined x32 getpid"
    );
    assert_eq!(
        run(&plan(&IMPLEMENTED, Some(p_x32_getpid))),
        WorkerExit::Signaled(libc::SIGSYS),
        "confined x32 getpid"
    );
}

/// D35 R-I: on this kernel, (1) a spawn with every implemented control works, whatever the AppArmor unprivileged
/// user-namespace restriction says (today's spawn creates no user namespace), and (2) what an unprivileged process
/// gets from `unshare(CLONE_NEWUSER)` plus its own uid map, which slice 4 (namespaces, uid map) would need. The outcome
/// must be one of the three consistent states; a written map that does not take effect fails the test. With
/// `NVSTX_SANDBOX_FACTS=<file>` the raw facts are written there (generic-host evidence, D35; not a CT run record).
#[test]
fn generic_host_sandbox_facts() {
    let uid = rustix::process::getuid().as_raw();
    UID_MAP_LINE.get_or_init(|| format!("0 {uid} 1\n").into_bytes());
    let full = run(&plan(&IMPLEMENTED, Some(p_ok)));
    assert_eq!(
        full,
        WorkerExit::Exited(0),
        "spawn with every implemented control"
    );
    let userns = run(&plan(&[Control::ParentDeath], Some(p_userns)));
    assert!(
        matches!(userns, WorkerExit::Exited(c) if c == 0 || (64..256).contains(&c)),
        "user-namespace probe: {}",
        userns_outcome(userns)
    );
    let Some(path) = std::env::var_os("NVSTX_SANDBOX_FACTS") else {
        return;
    };
    let os = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("PRETTY_NAME=")
                    .map(|v| v.trim_matches('"').to_owned())
            })
        })
        .unwrap_or_else(|| "absent".into());
    let release = read_line("/proc/sys/kernel/osrelease");
    let config = std::fs::read_to_string(format!("/boot/config-{release}")).map_or_else(
        |_| "unreadable".into(),
        |s| {
            s.lines()
                .filter(|l| {
                    [
                        "CONFIG_IA32_EMULATION",
                        "CONFIG_X86_X32_ABI",
                        "CONFIG_COMPAT=",
                        "CONFIG_COMPAT ",
                    ]
                    .iter()
                    .any(|k| l.contains(k))
                })
                .collect::<Vec<_>>()
                .join(" | ")
        },
    );
    let facts = [
        ("arch", std::env::consts::ARCH.to_owned()),
        ("os", os),
        ("uname_r", release),
        ("lsm", read_line("/sys/kernel/security/lsm")),
        (
            "apparmor_restrict_unprivileged_userns",
            read_line("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        ),
        (
            "unprivileged_userns_clone",
            read_line("/proc/sys/kernel/unprivileged_userns_clone"),
        ),
        (
            "max_user_namespaces",
            read_line("/proc/sys/user/max_user_namespaces"),
        ),
        ("own_uid_map", read_line("/proc/self/uid_map")),
        ("uid", uid.to_string()),
        ("landlock_abi", landlock_abi().to_string()),
        ("compat_config", config),
        ("spawn_all_implemented_controls", format!("{full:?}")),
        ("userns_probe", userns_outcome(userns)),
    ];
    let text: String = facts.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    std::fs::write(path, text).unwrap();
}

/// Regression for the cross-process race on the shared scratch tree (train-20261103T011238Z: exit 16 when another
/// test process unlinked this run's `scratch/new`). Runs `landlock_denies_outside_paths` in 8 processes at once, 4
/// rounds, as concurrent cargo runs on one host would, and requires every run to pass. Before the per-process scratch
/// name, the same check failed 12 of 80 runs with `Exited(16)`; one after another, 0 of 16.
#[test]
fn landlock_probe_survives_concurrent_runs() {
    use std::process::{Command, Stdio};
    let exe = std::env::current_exe().unwrap();
    let one = || {
        let mut c = Command::new(&exe);
        c.args([
            "--exact",
            "sandbox::spawn::tests::landlock_denies_outside_paths",
            "--test-threads=1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        c
    };
    let mut failed = Vec::new();
    let mut ran = 0;
    for _ in 0..4 {
        let kids: Vec<_> = (0..8).map(|_| one().spawn().unwrap()).collect();
        for k in kids {
            let o = k.wait_with_output().unwrap();
            ran += 1;
            let text = String::from_utf8_lossy(&o.stdout).to_string()
                + &String::from_utf8_lossy(&o.stderr);
            // the child must have run exactly the one test, so a filter that matched nothing cannot pass vacuously
            if !o.status.success() || !text.contains("1 passed") {
                failed.push(
                    text.lines()
                        .find(|l| l.contains("left:"))
                        .unwrap_or("no result line")
                        .to_owned(),
                );
            }
        }
    }
    assert_eq!(ran, 32);
    assert!(
        failed.is_empty(),
        "{} of {ran} concurrent runs failed: {failed:?}",
        failed.len()
    );
}

/// The trusted launcher moves its fds above the placement targets inside its `nvstx-worker@` unit, under the unit's
/// `LimitNOFILE` (64 in the template; a host without the preset drop-in keeps it). `F_DUPFD_CLOEXEC` refuses a floor
/// at or above the soft limit with EINVAL, so a floor of 100 failed every launch there with
/// `Spawn(Setup(InvalidInput))` and no worker started (S2.6 run 17 on the arm64 bench, 22 Nov 2026). Here a forked
/// child holds one source on fd 3, closes every other fd above 2 (so the test process's own fds cannot fill 4..63),
/// sets the template's soft limit and moves the source: the copy must land above fd 5 and below the limit.
#[test]
fn sources_move_above_the_targets_under_the_worker_unit_nofile_limit() {
    let src = rustix::fs::open(
        c"/dev/null",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let hard = rustix::process::getrlimit(Resource::Nofile).maximum;
    // SAFETY: ownership: the child gets copies of this process's fds and memory and ends in `_exit`, so no
    // destructor runs twice. bounds: no memory is passed. aliasing: the child makes only syscalls on stack values and
    // never allocates (a malloc lock another test thread held at the fork stays held in it). lifetime: the child
    // never returns from the branch below.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed: errno {}", errno());
    if pid == 0 {
        // SAFETY: ownership: dup2 changes only this child's fd table; whatever fd 3 held is a copy no live owner here
        // uses before `_exit`. bounds: integer arguments. aliasing: none. lifetime: fd 3 stays open until `_exit`.
        let moved = unsafe { libc::dup2(src.as_raw_fd(), 3) } == 3;
        let code = if !moved || sys_close_range(4, u32::MAX) != 0 {
            10
        } else if setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(64),
                maximum: hard,
            },
        )
        .is_err()
        {
            11
        } else {
            // SAFETY: ownership: fd 3 is open (the dup2 above) and is not closed while borrowed. bounds: n/a.
            // aliasing: only this borrow uses fd 3. lifetime: the borrow ends before `_exit`.
            match dup_high(unsafe { BorrowedFd::borrow_raw(3) }) {
                Ok(fd) if (6..64).contains(&fd.as_raw_fd()) => 0,
                Ok(_) => 12,
                Err(_) => 13,
            }
        };
        sys_exit(code);
    }
    let mut status: c_int = 0;
    // SAFETY: ownership: waits for this test's own child. bounds: `status` is a stack int the call writes.
    // aliasing: nothing else reads `status` during the call. lifetime: `status` outlives the call.
    let reaped = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(reaped, pid, "waitpid: errno {}", errno());
    assert!(libc::WIFEXITED(status), "child status {status:#x}");
    assert_eq!(
        libc::WEXITSTATUS(status),
        0,
        "10 fd setup, 11 setrlimit, 12 the copy landed outside 6..64, 13 dup_high refused (EINVAL: a floor at or \
         above the soft limit)"
    );
}
