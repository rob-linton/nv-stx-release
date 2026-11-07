//! Worker sandbox policy as data (SEAM-16 0.2 §3.21). No syscalls here: `sandbox::spawn` applies the policy, and
//! each control is qualified on the BF3 kernel before it is relied on (SEAM-16 §9 M0).
//!
//! OD-EXT-05 (a) / SEAM-19 OD-DEP-06 (a) are the working assumptions (operator decision, 31 October 2026 (D20)):
//! in-service spawn with seccomp and Landlock under a delegated cgroup subtree over the reserved UID range.

/// Linux namespaces a worker gets (SEAM-16 §3.21 "Namespaces").
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Namespace {
    /// user (uid/gid map to one slot uid)
    User,
    /// mount
    Mount,
    /// pid
    Pid,
    /// ipc
    Ipc,
    /// uts
    Uts,
    /// cgroup
    Cgroup,
    /// network (loopback only)
    Net,
}

/// One planned mount inside the worker's private mount namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mount {
    /// The verified package tree, read-only.
    PackageTree,
    /// The runtime-library set (dynamic loader, glibc, `libgcc_s`, declared qualified native dependencies),
    /// read-only (SEAM-16 0.2 §3.21; INV-EXT-10).
    RuntimeLibraries,
    /// Private tmpfs scratch of the given size.
    Scratch {
        /// Bytes.
        bytes: u64,
    },
    /// procfs for the worker's pid namespace with `subset=pid,hidepid=invisible`.
    Proc,
}

/// Landlock rights in the policy (ABI v1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LandlockRule {
    /// Read and execute beneath the package tree.
    PackageReadExecute,
    /// Read and execute beneath the runtime-library set.
    LibrariesReadExecute,
    /// Read and write beneath scratch.
    ScratchReadWrite,
}

/// The seccomp policy as data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeccompPolicy {
    /// Default action for a syscall outside `allow`: kill the process.
    pub default_kill_process: bool,
    /// Syscalls that always kill, whatever `allow` says (checked disjoint by `validate`).
    pub kill: Vec<&'static str>,
    /// `clone` is allowed only without any `CLONE_NEW*` flag (thread creation).
    pub clone_without_namespace_flags_only: bool,
    /// `clone3` answers `ENOSYS` (its flags sit behind a pointer seccomp cannot inspect).
    pub clone3_enosys: bool,
    /// Explicit allow list: [`WORKER_ALLOW`] for the build target in the production policy.
    pub allow: Vec<&'static str>,
}

/// The syscalls the real SDK worker makes from the seccomp install onwards (`execveat`, the loader, std start-up, the
/// `nvwk/1` loop and the panic-abort path), derived from an `strace -f` trace of the kill-list-only
/// `seccomp_worker` runs, not chosen by hand (design note §3.5 step 3 holds the command and the counts). It must be
/// re-derived whenever the SDK runtime changes. `execveat` stays allowed after exec because the filter is inherited;
/// Landlock `EXECUTE` limits what can be exec'd to the package tree and the runtime libraries.
///
/// The trace was taken on the development workstation (glibc 2.43), whose `abort()` makes no `rt_sigprocmask` call.
/// glibc 2.35's abort path does (x86_64 syscall 14): on the x86_64 builder (Ubuntu 22.04, glibc 2.35) a panicking
/// worker was killed with SIGSYS instead of aborting (kernel audit `syscall=14`; `allowlist_keeps_a_panic_a_panic`
/// red at f4b6a410, 2 November 2026), so it is on the list, as on the aarch64 list derived on glibc 2.35. It changes
/// only the calling thread's signal mask and cannot hold off the broker's kill, which is `SIGKILL` through a pidfd.
#[cfg(target_arch = "x86_64")]
pub const WORKER_ALLOW: &[&str] = &[
    "access",
    "arch_prctl",
    "brk",
    "close",
    "execveat",
    "exit_group",
    "fcntl",
    "fstat",
    "getpid",
    "getrandom",
    "gettid",
    "mmap",
    "mprotect",
    "munmap",
    "newfstatat",
    "openat",
    "poll",
    "pread64",
    "prlimit64",
    "read",
    "readlink",
    "recvfrom",
    "rseq",
    "rt_sigaction",
    "rt_sigprocmask",
    "set_robust_list",
    "set_tid_address",
    "sigaltstack",
    "tgkill",
    "write",
];

/// The aarch64 list, derived the same way on the native aarch64 builder (glibc 2.35): `offcard_build.py test
/// --strace-exact` of the same two kill-list-only runs (build `20261101T053213Z-3ed1bcc95cdc`; design note §3.5 step
/// 3). aarch64 has only the `*at` and `ppoll` forms, and its glibc abort path adds `rt_sigprocmask`.
///
/// `fstat` comes from the card's glibc 2.39 (fsp01, DCR-12, 7 November 2026). The worker was killed with SIGSYS at
/// aarch64 syscall 80 (`fstat`; kernel audit `type=1326 … syscall=80`, all four kills). The same derivation over
/// `strace -f` traces captured on the card (run `dcr12-strace-r2`: the two kill-list-only runs, trace sha256
/// `fe49bc12…` and `28ad79ba…`) gives this list with `fstat` in place of `newfstatat`: glibc 2.39 calls `fstat` where
/// 2.35 calls `newfstatat`. Both stay, because the list is the union of the two derivations and 2.35 still runs on
/// the builders and on Ubuntu 22.04 generic hosts.
#[cfg(target_arch = "aarch64")]
pub const WORKER_ALLOW: &[&str] = &[
    "brk",
    "close",
    "execveat",
    "exit_group",
    "faccessat",
    "fcntl",
    "fstat",
    "getpid",
    "getrandom",
    "gettid",
    "mmap",
    "mprotect",
    "munmap",
    "newfstatat",
    "openat",
    "ppoll",
    "prlimit64",
    "read",
    "readlinkat",
    "recvfrom",
    "rseq",
    "rt_sigaction",
    "rt_sigprocmask",
    "set_robust_list",
    "set_tid_address",
    "sigaltstack",
    "tgkill",
    "write",
];

/// Not derived for this architecture: empty, so the production program kills the worker at `execveat` itself
/// (fail-closed; `unqualified_arch_fails_closed_at_exec`).
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub const WORKER_ALLOW: &[&str] = &[];

/// Syscalls that always kill a worker (SEAM-16 0.2 §3.21 "Syscalls").
pub const ALWAYS_KILL: [&str; 18] = [
    "unshare",
    "setns",
    "mount",
    "umount2",
    "pivot_root",
    "open_tree",
    "move_mount",
    "fsopen",
    "fsmount",
    "fsconfig",
    "bpf",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "perf_event_open",
    "userfaultfd",
    "keyctl",
    "io_uring_setup",
];

/// Per-worker resource limits (the SEAM-19 `WorkerLimits` / SEAM-21 `WorkerPoolSpec` per-worker fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerLimits {
    /// cgroup `memory.max`.
    pub memory_max_bytes: u64,
    /// cgroup `cpu.max` in milli-CPUs.
    pub cpu_quota_milli: u32,
    /// cgroup `pids.max`.
    pub pids_max: u32,
    /// `RLIMIT_NOFILE`.
    pub nofile_max: u32,
    /// Scratch tmpfs size.
    pub scratch_bytes: u64,
}

/// SEAM-16 §3.21 / §3.30 defaults ([PROPOSED]; BF3 values measured by WP-M0-15 task 5, OD-EXT-14).
pub const DEFAULT_LIMITS: WorkerLimits = WorkerLimits {
    memory_max_bytes: 256 << 20,
    cpu_quota_milli: 1000,
    pids_max: 32,
    nofile_max: 64,
    scratch_bytes: 64 << 20,
};

/// Upper bound on per-worker memory (SEAM-16 §3.21 "max 2 GiB").
pub const MAX_MEMORY_BYTES: u64 = 2 << 30;

/// The complete sandbox policy of one worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxPolicy {
    /// Namespaces created.
    pub namespaces: Vec<Namespace>,
    /// Mount plan.
    pub mounts: Vec<Mount>,
    /// Landlock rules.
    pub landlock: Vec<LandlockRule>,
    /// seccomp.
    pub seccomp: SeccompPolicy,
    /// `PR_SET_NO_NEW_PRIVS`.
    pub no_new_privs: bool,
    /// Limits.
    pub limits: WorkerLimits,
    /// `RLIMIT_MEMLOCK` (0 except qualified native profiles).
    pub memlock_bytes: u64,
    /// `RLIMIT_CORE` (0 in production).
    pub core_bytes: u64,
}

/// Why a policy is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// A required namespace is missing.
    MissingNamespace(Namespace),
    /// Memory zero or above the 2 GiB maximum.
    Memory,
    /// No CPU, pid, fd or scratch budget.
    ZeroBudget,
    /// A mandatory kill-list syscall is missing from `kill`.
    MissingKill(&'static str),
    /// A syscall is on both the allow and the kill list.
    AllowKillOverlap(&'static str),
    /// `clone3` not answered with `ENOSYS`, or `clone` not restricted to thread creation.
    CloneUnrestricted,
    /// `no_new_privs` off, memlock or core above zero, or the default action is not kill.
    Privilege,
}

impl SandboxPolicy {
    /// The SEAM-16 0.2 §3.21 policy for `limits`.
    pub fn for_worker(limits: WorkerLimits) -> SandboxPolicy {
        // SEAM-16 INV-EXT-01 OD-EXT-05: confined in-service spawn (seccomp, Landlock, delegated cgroup subtree,
        // reserved UID range) is the D20 working assumption; plugin code never runs inside a trusted service.
        SandboxPolicy {
            namespaces: vec![
                Namespace::User,
                Namespace::Mount,
                Namespace::Pid,
                Namespace::Ipc,
                Namespace::Uts,
                Namespace::Cgroup,
                Namespace::Net,
            ],
            mounts: vec![
                Mount::PackageTree,
                Mount::RuntimeLibraries,
                Mount::Scratch {
                    bytes: limits.scratch_bytes,
                },
                Mount::Proc,
            ],
            landlock: vec![
                LandlockRule::PackageReadExecute,
                LandlockRule::LibrariesReadExecute,
                LandlockRule::ScratchReadWrite,
            ],
            seccomp: SeccompPolicy {
                default_kill_process: true,
                kill: ALWAYS_KILL.to_vec(),
                clone_without_namespace_flags_only: true,
                clone3_enosys: true,
                allow: WORKER_ALLOW.to_vec(),
            },
            no_new_privs: true,
            limits,
            memlock_bytes: 0,
            core_bytes: 0,
        }
    }

    /// Validates the policy; a worker is never spawned under an invalid one.
    pub fn validate(&self) -> Result<(), PolicyError> {
        for ns in [
            Namespace::User,
            Namespace::Mount,
            Namespace::Pid,
            Namespace::Ipc,
            Namespace::Uts,
            Namespace::Cgroup,
            Namespace::Net,
        ] {
            if !self.namespaces.contains(&ns) {
                return Err(PolicyError::MissingNamespace(ns));
            }
        }
        let l = self.limits;
        if l.memory_max_bytes == 0 || l.memory_max_bytes > MAX_MEMORY_BYTES {
            return Err(PolicyError::Memory);
        }
        if l.cpu_quota_milli == 0 || l.pids_max == 0 || l.nofile_max == 0 || l.scratch_bytes == 0 {
            return Err(PolicyError::ZeroBudget);
        }
        // SEAM-16 INV-EXT-31: a worker gets no device, mount or kernel-surface access; it cannot regain
        // capabilities through a nested user namespace (SEAM-16 0.2 §3.21).
        for k in ALWAYS_KILL {
            if !self.seccomp.kill.contains(&k) {
                return Err(PolicyError::MissingKill(k));
            }
        }
        if let Some(s) = self
            .seccomp
            .allow
            .iter()
            .find(|a| self.seccomp.kill.contains(a))
        {
            return Err(PolicyError::AllowKillOverlap(s));
        }
        if !self.seccomp.clone3_enosys || !self.seccomp.clone_without_namespace_flags_only {
            return Err(PolicyError::CloneUnrestricted);
        }
        if !self.no_new_privs
            || self.memlock_bytes != 0
            || self.core_bytes != 0
            || !self.seccomp.default_kill_process
        {
            return Err(PolicyError::Privilege);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plugin panic must end in SIGABRT, not a sandbox kill, on every glibc the product runs on: the abort path's
    /// calls are on each derived list, `rt_sigprocmask` included (glibc 2.35's `abort()` makes it; glibc 2.43's does
    /// not, so a list traced on 2.43 alone misses it). This guard fails on any host if the rule is removed. Its
    /// behavioural oracle is `allowlist_keeps_a_panic_a_panic` on a glibc 2.35 host (the x86_64 builder: SIGSYS without
    /// the rule, SIGABRT with it).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn abort_path_syscalls_are_on_every_qualified_list() {
        for s in [
            "rt_sigprocmask",
            "rt_sigaction",
            "tgkill",
            "getpid",
            "gettid",
        ] {
            assert!(WORKER_ALLOW.contains(&s), "{s} missing from WORKER_ALLOW");
        }
    }

    /// Both glibc derivations of the aarch64 list are kept: 2.35 (builder) stats an open file with `newfstatat`, 2.39
    /// (the card, DCR-12) with `fstat`. Dropping either kills every worker on that glibc at start-up. The behavioural
    /// oracle is `allowlist_runs_the_real_sdk_worker` on each glibc (the card: SIGSYS at syscall 80 without `fstat`).
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn aarch64_list_holds_both_glibc_stat_forms() {
        for s in ["fstat", "newfstatat"] {
            assert!(WORKER_ALLOW.contains(&s), "{s} missing from WORKER_ALLOW");
        }
    }

    #[test]
    fn ct_ext_36_policy_defaults_match_seam_16() {
        let p = SandboxPolicy::for_worker(DEFAULT_LIMITS);
        assert_eq!(p.validate(), Ok(()));
        assert_eq!(p.limits.memory_max_bytes, 256 << 20);
        assert_eq!(p.limits.pids_max, 32);
        assert_eq!(p.limits.nofile_max, 64);
        assert!(p.mounts.contains(&Mount::RuntimeLibraries));
        assert!(p.mounts.contains(&Mount::Scratch { bytes: 64 << 20 }));
        assert_eq!(p.memlock_bytes, 0);
    }

    #[test]
    fn ct_ext_36_policy_rejects_weakened_controls() {
        let base = SandboxPolicy::for_worker(DEFAULT_LIMITS);

        let mut p = base.clone();
        p.seccomp.kill.retain(|s| *s != "unshare");
        assert_eq!(p.validate(), Err(PolicyError::MissingKill("unshare")));

        let mut p = base.clone();
        p.seccomp.allow.push("ptrace");
        assert_eq!(p.validate(), Err(PolicyError::AllowKillOverlap("ptrace")));

        let mut p = base.clone();
        p.seccomp.clone3_enosys = false;
        assert_eq!(p.validate(), Err(PolicyError::CloneUnrestricted));

        let mut p = base.clone();
        p.namespaces.retain(|n| *n != Namespace::Net);
        assert_eq!(
            p.validate(),
            Err(PolicyError::MissingNamespace(Namespace::Net))
        );

        let mut p = base.clone();
        p.memlock_bytes = 1;
        assert_eq!(p.validate(), Err(PolicyError::Privilege));

        let mut p = base.clone();
        p.no_new_privs = false;
        assert_eq!(p.validate(), Err(PolicyError::Privilege));

        let over = WorkerLimits {
            memory_max_bytes: MAX_MEMORY_BYTES + 1,
            ..DEFAULT_LIMITS
        };
        assert_eq!(
            SandboxPolicy::for_worker(over).validate(),
            Err(PolicyError::Memory)
        );
        let at_max = WorkerLimits {
            memory_max_bytes: MAX_MEMORY_BYTES,
            ..DEFAULT_LIMITS
        };
        assert_eq!(
            SandboxPolicy::for_worker(at_max).validate(),
            Ok(()),
            "positive pair at the bound"
        );
        let zero_pids = WorkerLimits {
            pids_max: 0,
            ..DEFAULT_LIMITS
        };
        assert_eq!(
            SandboxPolicy::for_worker(zero_pids).validate(),
            Err(PolicyError::ZeroBudget)
        );
    }
}
