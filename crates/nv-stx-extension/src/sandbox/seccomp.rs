//! `SeccompPolicy` → classic-BPF program (SEAM-16 0.3 §3.21 "Syscalls"; design note §3.1).
//!
//! Pure data, no `unsafe`; `sandbox::spawn` installs the program. The layout is:
//! 1. the architecture check, which kills on any other architecture and, on x86_64, on the x32 numbering;
//! 2. the kill list;
//! 3. `clone` with any `CLONE_NEW*` flag in arg 0 → kill, otherwise allowed;
//! 4. `clone3` → `ERRNO(ENOSYS)`, because its flags sit behind a pointer that seccomp cannot inspect, so glibc and
//!    std fall back to `clone`;
//! 5. the allowlist;
//! 6. the default action.
//!
//! Syscall numbers come from `libc::SYS_*`, so they are correct for the target by construction.

use libc::sock_filter;

use super::policy::SeccompPolicy;

/// `SECCOMP_RET_KILL_PROCESS`.
pub const RET_KILL_PROCESS: u32 = 0x8000_0000;
/// `SECCOMP_RET_ERRNO`.
pub const RET_ERRNO: u32 = 0x0005_0000;
/// `SECCOMP_RET_ALLOW`.
pub const RET_ALLOW: u32 = 0x7fff_0000;

const LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
#[cfg(any(target_arch = "x86_64", test))] // the x32-ABI check and the test interpreter use it
const JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
const JSET_K: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
const RET_K: u16 = 0x06; // BPF_RET | BPF_K

/// Offsets in `struct seccomp_data`.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
/// Low 32 bits of `args[0]` (little-endian targets: x86_64 and aarch64).
const OFF_ARG0_LO: u32 = 16;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

/// Every `CLONE_NEW*` flag.
pub const CLONE_NEW_MASK: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | 0x0000_0080) as u32; // CLONE_NEWTIME

/// Why a policy could not be compiled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompileError {
    /// A syscall name this compiler does not know; a policy is never compiled with an entry dropped.
    UnknownSyscall(String),
}

/// The syscall number of `name` on the build target.
pub fn syscall_nr(name: &str) -> Option<u32> {
    let nr = match name {
        "unshare" => libc::SYS_unshare,
        "setns" => libc::SYS_setns,
        "mount" => libc::SYS_mount,
        "umount2" => libc::SYS_umount2,
        "pivot_root" => libc::SYS_pivot_root,
        "open_tree" => libc::SYS_open_tree,
        "move_mount" => libc::SYS_move_mount,
        "fsopen" => libc::SYS_fsopen,
        "fsmount" => libc::SYS_fsmount,
        "fsconfig" => libc::SYS_fsconfig,
        "bpf" => libc::SYS_bpf,
        "ptrace" => libc::SYS_ptrace,
        "process_vm_readv" => libc::SYS_process_vm_readv,
        "process_vm_writev" => libc::SYS_process_vm_writev,
        "perf_event_open" => libc::SYS_perf_event_open,
        "userfaultfd" => libc::SYS_userfaultfd,
        "keyctl" => libc::SYS_keyctl,
        "add_key" => libc::SYS_add_key,
        "request_key" => libc::SYS_request_key,
        "io_uring_setup" => libc::SYS_io_uring_setup,
        "init_module" => libc::SYS_init_module,
        "finit_module" => libc::SYS_finit_module,
        "kexec_load" => libc::SYS_kexec_load,
        "clone" => libc::SYS_clone,
        "clone3" => libc::SYS_clone3,
        "read" => libc::SYS_read,
        "write" => libc::SYS_write,
        "close" => libc::SYS_close,
        "exit" => libc::SYS_exit,
        "exit_group" => libc::SYS_exit_group,
        "getpid" => libc::SYS_getpid,
        // the SDK worker allowlist (`policy::WORKER_ALLOW`, derived by trace; design note §3.5 step 3)
        "brk" => libc::SYS_brk,
        "execveat" => libc::SYS_execveat,
        "fcntl" => libc::SYS_fcntl,
        "fstat" => libc::SYS_fstat,
        "getrandom" => libc::SYS_getrandom,
        "gettid" => libc::SYS_gettid,
        "mmap" => libc::SYS_mmap,
        "mprotect" => libc::SYS_mprotect,
        "munmap" => libc::SYS_munmap,
        "newfstatat" => libc::SYS_newfstatat,
        "openat" => libc::SYS_openat,
        "pread64" => libc::SYS_pread64,
        "prlimit64" => libc::SYS_prlimit64,
        "recvfrom" => libc::SYS_recvfrom,
        "rseq" => libc::SYS_rseq,
        "rt_sigaction" => libc::SYS_rt_sigaction,
        "set_robust_list" => libc::SYS_set_robust_list,
        "set_tid_address" => libc::SYS_set_tid_address,
        "sigaltstack" => libc::SYS_sigaltstack,
        "tgkill" => libc::SYS_tgkill,
        // the aarch64 forms (aarch64 has only the `*at` and `ppoll` calls; both arches have these numbers)
        "faccessat" => libc::SYS_faccessat,
        "ppoll" => libc::SYS_ppoll,
        "readlinkat" => libc::SYS_readlinkat,
        "rt_sigprocmask" => libc::SYS_rt_sigprocmask,
        // on no production list: the DENY test's control adds them to WORKER_ALLOW (`UdpSocket::bind`)
        "socket" => libc::SYS_socket,
        "bind" => libc::SYS_bind,
        // x86_64-only numbers (aarch64 has only the `*at` and `ppoll` forms)
        #[cfg(target_arch = "x86_64")]
        "access" => libc::SYS_access,
        #[cfg(target_arch = "x86_64")]
        "arch_prctl" => libc::SYS_arch_prctl,
        #[cfg(target_arch = "x86_64")]
        "poll" => libc::SYS_poll,
        #[cfg(target_arch = "x86_64")]
        "readlink" => libc::SYS_readlink,
        _ => return None,
    };
    u32::try_from(nr).ok()
}

fn stmt(code: u16, k: u32) -> sock_filter {
    sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

/// `if nr == name { return action }`.
fn rule(prog: &mut Vec<sock_filter>, nr: u32, action: u32) {
    prog.push(jump(JEQ_K, nr, 0, 1));
    prog.push(stmt(RET_K, action));
}

fn nr_of(name: &str) -> Result<u32, CompileError> {
    syscall_nr(name).ok_or_else(|| CompileError::UnknownSyscall(name.to_owned()))
}

/// Compiles the policy for the build target. `default_kill_process` selects the final action (kill, or allow in a
/// test-only plan that qualifies the kill list on its own).
pub fn compile(p: &SeccompPolicy) -> Result<Vec<sock_filter>, CompileError> {
    let mut prog = vec![
        stmt(LD_W_ABS, OFF_ARCH),
        jump(JEQ_K, AUDIT_ARCH, 1, 0),
        stmt(RET_K, RET_KILL_PROCESS),
        stmt(LD_W_ABS, OFF_NR),
    ];
    #[cfg(target_arch = "x86_64")]
    {
        // The x32 ABI reuses the x86_64 audit arch with bit 30 set in the number: kill it rather than let it
        // bypass the table.
        prog.push(jump(JGE_K, 0x4000_0000, 0, 1));
        prog.push(stmt(RET_K, RET_KILL_PROCESS));
    }
    // SEAM-16 INV-EXT-01: the worker cannot reach the kernel surfaces the kill list names.
    for name in &p.kill {
        rule(&mut prog, nr_of(name)?, RET_KILL_PROCESS);
    }
    if p.clone_without_namespace_flags_only {
        // clone: no new namespace, so no capabilities regained through a nested user namespace (SEAM-16 0.2 §3.21)
        prog.push(jump(JEQ_K, nr_of("clone")?, 0, 4));
        prog.push(stmt(LD_W_ABS, OFF_ARG0_LO));
        prog.push(jump(JSET_K, CLONE_NEW_MASK, 0, 1));
        prog.push(stmt(RET_K, RET_KILL_PROCESS));
        prog.push(stmt(RET_K, RET_ALLOW));
    }
    if p.clone3_enosys {
        rule(
            &mut prog,
            nr_of("clone3")?,
            RET_ERRNO | (libc::ENOSYS as u32),
        );
    }
    for name in &p.allow {
        rule(&mut prog, nr_of(name)?, RET_ALLOW);
    }
    prog.push(stmt(
        RET_K,
        if p.default_kill_process {
            RET_KILL_PROCESS
        } else {
            RET_ALLOW
        },
    ));
    Ok(prog)
}

#[cfg(test)]
mod tests {
    use super::super::policy::{ALWAYS_KILL, DEFAULT_LIMITS, SandboxPolicy, WORKER_ALLOW};
    use super::*;

    /// The action the program returns for syscall `nr` with arg0 `a0` (a tiny BPF interpreter for the opcodes
    /// above), so the tests check behaviour, not instruction text.
    fn run(prog: &[sock_filter], arch: u32, nr: u32, a0: u32) -> u32 {
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let i = prog[pc];
            match i.code {
                LD_W_ABS => {
                    acc = match i.k {
                        OFF_NR => nr,
                        OFF_ARCH => arch,
                        OFF_ARG0_LO => a0,
                        k => panic!("load at {k}"),
                    };
                    pc += 1;
                }
                JEQ_K | JGE_K | JSET_K => {
                    let t = match i.code {
                        JEQ_K => acc == i.k,
                        JGE_K => acc >= i.k,
                        _ => acc & i.k != 0,
                    };
                    pc += 1 + usize::from(if t { i.jt } else { i.jf });
                }
                RET_K => return i.k,
                c => panic!("opcode {c:#x}"),
            }
        }
    }

    fn nr(n: &str) -> u32 {
        syscall_nr(n).unwrap()
    }

    #[test]
    fn seccomp_program_structure() {
        let p = SandboxPolicy::for_worker(DEFAULT_LIMITS).seccomp;
        let prog = compile(&p).unwrap();
        // architecture check first
        assert_eq!(run(&prog, 0xDEAD_BEEF, nr("getpid"), 0), RET_KILL_PROCESS);
        for k in ALWAYS_KILL {
            assert_eq!(run(&prog, AUDIT_ARCH, nr(k), 0), RET_KILL_PROCESS, "{k}");
        }
        let clone = nr("clone");
        assert_eq!(
            run(&prog, AUDIT_ARCH, clone, libc::CLONE_NEWUSER as u32),
            RET_KILL_PROCESS
        );
        assert_eq!(
            run(&prog, AUDIT_ARCH, clone, libc::CLONE_NEWNS as u32),
            RET_KILL_PROCESS
        );
        // positive: thread creation (no namespace flag) is allowed
        let thread = (libc::CLONE_VM | libc::CLONE_THREAD | libc::CLONE_SIGHAND) as u32;
        assert_eq!(run(&prog, AUDIT_ARCH, clone, thread), RET_ALLOW);
        assert_eq!(
            run(&prog, AUDIT_ARCH, nr("clone3"), 0),
            RET_ERRNO | libc::ENOSYS as u32
        );
        // the production default kills anything not allowed (`socket` is outside WORKER_ALLOW) ...
        let socket = u32::try_from(libc::SYS_socket).unwrap();
        assert_eq!(run(&prog, AUDIT_ARCH, socket, 0), RET_KILL_PROCESS);
        // ... and allows what the list names (empty, so nothing, on an arch not yet derived)
        for a in WORKER_ALLOW {
            assert_eq!(run(&prog, AUDIT_ARCH, nr(a), 0), RET_ALLOW, "{a}");
        }
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            run(&prog, AUDIT_ARCH, 0x4000_0000 | nr("getpid"), 0),
            RET_KILL_PROCESS
        );
    }

    #[test]
    fn allowlist_and_default_allow() {
        let mut p = SandboxPolicy::for_worker(DEFAULT_LIMITS).seccomp;
        p.allow = vec!["getpid", "write"];
        let prog = compile(&p).unwrap();
        assert_eq!(run(&prog, AUDIT_ARCH, nr("getpid"), 0), RET_ALLOW);
        assert_eq!(run(&prog, AUDIT_ARCH, nr("read"), 0), RET_KILL_PROCESS);
        p.default_kill_process = false;
        let open = compile(&p).unwrap();
        assert_eq!(run(&open, AUDIT_ARCH, nr("read"), 0), RET_ALLOW);
        // the kill list holds under a default-allow plan
        assert_eq!(run(&open, AUDIT_ARCH, nr("ptrace"), 0), RET_KILL_PROCESS);
    }

    #[test]
    fn unknown_syscall_is_an_error_not_a_gap() {
        let mut p = SandboxPolicy::for_worker(DEFAULT_LIMITS).seccomp;
        p.kill.push("no_such_syscall");
        assert_eq!(
            compile(&p).err(),
            Some(CompileError::UnknownSyscall("no_such_syscall".to_owned()))
        );
        p.kill.pop();
        assert!(compile(&p).is_ok());
    }
}
