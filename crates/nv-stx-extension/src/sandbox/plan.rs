//! `SandboxPolicy` → `SpawnPlan`: everything `sandbox::spawn` needs, built before `clone3` (SEAM-16 0.3 §3.21;
//! design note §3.1 step 1). Pure data, no `unsafe`.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::path::PathBuf;

use super::landlock;
use super::policy::{LandlockRule, Namespace, PolicyError, SandboxPolicy};
use super::seccomp::{self, CompileError};

/// One confinement control of a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Control {
    /// User, mount, pid, net, ipc, uts and cgroup namespaces.
    Namespaces,
    /// The private root: `/pkg`, runtime libraries, `/scratch`, `/proc`, `pivot_root`.
    Mounts,
    /// The uid/gid map onto the worker's slot uid.
    UidMap,
    /// The cgroup v2 leaf with memory, pids and cpu limits and `cgroup.kill`.
    Cgroup,
    /// The seccomp-BPF filter.
    Seccomp,
    /// The Landlock rule set.
    Landlock,
    /// `RLIMIT_NOFILE`, `RLIMIT_MEMLOCK`, `RLIMIT_CORE`.
    Rlimits,
    /// `PR_SET_NO_NEW_PRIVS`.
    NoNewPrivs,
    /// fds 0-3 only, everything else closed; empty `envp`.
    FdHygiene,
    /// `PR_SET_PDEATHSIG(SIGKILL)` with the parent-alive check.
    ParentDeath,
}

/// The controls `sandbox::spawn` implements and has qualified off card (WP-M0-15 slice 3). The others are refused,
/// never skipped: namespaces, mounts and the uid map are slice 4 (card tier U), and the cgroup is tier P.
pub const IMPLEMENTED: [Control; 6] = [
    Control::Seccomp,
    Control::Landlock,
    Control::Rlimits,
    Control::NoNewPrivs,
    Control::FdHygiene,
    Control::ParentDeath,
];

/// Where the worker's files are, for the Landlock rules (before the mount namespace exists they are host paths).
#[derive(Clone, Debug)]
pub struct WorkerPaths {
    /// The unpacked package tree.
    pub package: PathBuf,
    /// The runtime-library directories (SEAM-16 0.2 §3.21).
    pub libraries: Vec<PathBuf>,
    /// The scratch directory.
    pub scratch: PathBuf,
}

/// One Landlock path-beneath rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathRule {
    /// The directory.
    pub path: PathBuf,
    /// The rights granted beneath it.
    pub access: u64,
}

/// The resource limits applied in the child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rlimits {
    /// `RLIMIT_NOFILE`.
    pub nofile: u64,
    /// `RLIMIT_MEMLOCK` (bytes).
    pub memlock: u64,
    /// `RLIMIT_CORE` (bytes).
    pub core: u64,
}

/// Why a plan could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// The policy failed `SandboxPolicy::validate`.
    Policy(PolicyError),
    /// The seccomp program could not be compiled.
    Seccomp(CompileError),
    /// An argument contains a NUL byte.
    Argument,
}

/// Everything the spawner needs.
#[derive(Clone, Debug)]
pub struct SpawnPlan {
    pub(crate) controls: BTreeSet<Control>,
    pub(crate) clone_flags: u64,
    pub(crate) seccomp: Vec<libc::sock_filter>,
    pub(crate) landlock: Vec<PathRule>,
    pub(crate) rlimits: Rlimits,
    pub(crate) argv: Vec<CString>,
    /// How long `spawn` waits for exec before killing the child (`spawn::EXEC_DEADLINE` by default).
    pub(crate) exec_deadline: std::time::Duration,
    /// The trusted launcher's in-unit plan ([`SpawnPlan::in_unit`]): only `spawn::exec_in_place` runs it, because its
    /// namespaces, mounts, uid and cgroup come from the systemd unit; `spawn` refuses it.
    pub(crate) in_unit: bool,
    #[cfg(test)]
    pub(crate) probe: Option<fn() -> i32>,
    #[cfg(test)]
    pub(crate) fault: Option<super::spawn::Stage>,
    /// Test-only: the child sleeps this long before exec (bounded-wait fixture).
    #[cfg(test)]
    pub(crate) stall: Option<std::time::Duration>,
}

impl SpawnPlan {
    /// The plan of a validated policy. A policy that fails validation never becomes a plan.
    pub fn from_policy(
        policy: &SandboxPolicy,
        paths: &WorkerPaths,
        entry: &str,
    ) -> Result<SpawnPlan, PlanError> {
        policy.validate().map_err(PlanError::Policy)?;
        let seccomp = seccomp::compile(&policy.seccomp).map_err(PlanError::Seccomp)?;
        let mut clone_flags = libc::CLONE_PIDFD as u64;
        for ns in &policy.namespaces {
            clone_flags |= match ns {
                Namespace::User => libc::CLONE_NEWUSER,
                Namespace::Mount => libc::CLONE_NEWNS,
                Namespace::Pid => libc::CLONE_NEWPID,
                Namespace::Ipc => libc::CLONE_NEWIPC,
                Namespace::Uts => libc::CLONE_NEWUTS,
                Namespace::Cgroup => libc::CLONE_NEWCGROUP,
                Namespace::Net => libc::CLONE_NEWNET,
            } as u64;
        }
        let mut landlock = Vec::new();
        for rule in &policy.landlock {
            let access = landlock::access(*rule);
            match rule {
                LandlockRule::PackageReadExecute => landlock.push(PathRule {
                    path: paths.package.clone(),
                    access,
                }),
                LandlockRule::LibrariesReadExecute => {
                    landlock.extend(paths.libraries.iter().map(|p| PathRule {
                        path: p.clone(),
                        access,
                    }))
                }
                LandlockRule::ScratchReadWrite => landlock.push(PathRule {
                    path: paths.scratch.clone(),
                    access,
                }),
            }
        }
        Ok(SpawnPlan {
            // every production plan needs every control
            controls: [
                Control::Namespaces,
                Control::Mounts,
                Control::UidMap,
                Control::Cgroup,
                Control::Seccomp,
                Control::Landlock,
                Control::Rlimits,
                Control::NoNewPrivs,
                Control::FdHygiene,
                Control::ParentDeath,
            ]
            .into_iter()
            .collect(),
            clone_flags,
            seccomp,
            landlock,
            rlimits: Rlimits {
                nofile: u64::from(policy.limits.nofile_max),
                memlock: policy.memlock_bytes,
                core: policy.core_bytes,
            },
            argv: vec![CString::new(entry).map_err(|_| PlanError::Argument)?],
            exec_deadline: super::spawn::EXEC_DEADLINE,
            in_unit: false,
            #[cfg(test)]
            probe: None,
            #[cfg(test)]
            fault: None,
            #[cfg(test)]
            stall: None,
        })
    }

    /// The controls this plan needs.
    pub fn controls(&self) -> &BTreeSet<Control> {
        &self.controls
    }

    /// The `clone3` flags.
    pub fn clone_flags(&self) -> u64 {
        self.clone_flags
    }

    /// The controls of this plan that the spawner does not implement yet.
    pub fn unimplemented(&self) -> Vec<Control> {
        self.controls
            .iter()
            .copied()
            .filter(|c| !IMPLEMENTED.contains(c))
            .collect()
    }

    /// local development, never isolation evidence: the plan of a validated policy reduced to the controls the
    /// spawner implements (`IMPLEMENTED`), with no namespace flag. Seccomp, Landlock and the rlimits are the
    /// production ones of `policy`; there is no namespace, private mount, uid map or cgroup (SEAM-16 §3.21 "Local
    /// development launch"). A run under it is never isolation, conformance or card evidence. Compiled only with the
    /// feature `local-launch`, which only nv-stx-plugin enables (check-layers).
    #[cfg(any(test, feature = "local-launch"))]
    pub fn local_dev(
        policy: &SandboxPolicy,
        paths: &WorkerPaths,
        entry: &str,
    ) -> Result<SpawnPlan, PlanError> {
        let mut plan = SpawnPlan::from_policy(policy, paths, entry)?;
        plan.controls = IMPLEMENTED.into_iter().collect();
        plan.clone_flags = libc::CLONE_PIDFD as u64;
        Ok(plan)
    }
}

impl SpawnPlan {
    /// The trusted launcher's plan inside an `nvstx-worker@<uid>.service` unit (SEAM-16 §12.2 R-16, R-22; SEAM-19
    /// §3.5): systemd has already applied the unit's identity, namespaces, empty root and cgroup (R-10, R-11, R-12,
    /// R-14), so the launcher applies the rest, `IMPLEMENTED`, in place, with no `clone3`. Seccomp and the rlimits are
    /// the production ones of `policy`. Landlock grants read and execute beneath the runtime-library directories only:
    /// the executable is reached through the fd the broker passed (a file rule `spawn::exec_in_place` adds), never
    /// a path, and the package-directory fd and scratch are not passed yet, so the worker has no writable directory.
    pub fn in_unit(
        policy: &SandboxPolicy,
        libraries: &[PathBuf],
        entry: &str,
    ) -> Result<SpawnPlan, PlanError> {
        // no package or scratch path exists in the unit: their rules are built empty and dropped
        let paths = WorkerPaths {
            package: PathBuf::new(),
            libraries: libraries.to_vec(),
            scratch: PathBuf::new(),
        };
        let mut plan = SpawnPlan::from_policy(policy, &paths, entry)?;
        plan.landlock.retain(|r| !r.path.as_os_str().is_empty());
        plan.controls = IMPLEMENTED.into_iter().collect();
        plan.clone_flags = libc::CLONE_PIDFD as u64;
        plan.in_unit = true;
        Ok(plan)
    }
}

/// The label every local-development plan and its runs carry (SEAM-16 §3.21 "Local development launch").
pub const LOCAL_DEV_LABEL: &str = "local development, never isolation evidence";

#[cfg(test)]
mod tests {
    use super::super::policy::DEFAULT_LIMITS;
    use super::*;

    fn paths() -> WorkerPaths {
        WorkerPaths {
            package: "/pkg".into(),
            libraries: vec!["/usr/lib".into()],
            scratch: "/scratch".into(),
        }
    }

    #[test]
    fn production_plan_needs_every_control() {
        let p = SpawnPlan::from_policy(&SandboxPolicy::for_worker(DEFAULT_LIMITS), &paths(), "w")
            .unwrap();
        for f in [
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWNS,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWNET,
            libc::CLONE_NEWIPC,
            libc::CLONE_NEWUTS,
            libc::CLONE_NEWCGROUP,
            libc::CLONE_PIDFD,
        ] {
            assert_ne!(p.clone_flags() & f as u64, 0, "{f:#x}");
        }
        assert_eq!(
            p.unimplemented(),
            vec![
                Control::Namespaces,
                Control::Mounts,
                Control::UidMap,
                Control::Cgroup
            ]
        );
        assert_eq!(
            (p.rlimits.nofile, p.rlimits.memlock, p.rlimits.core),
            (64, 0, 0)
        );
        assert_eq!(p.landlock.len(), 3);
    }

    /// The local-development plan keeps the production seccomp program, Landlock rules and rlimits, needs only the
    /// implemented controls and asks `clone3` for no namespace (SEAM-16 §3.21 "Local development launch").
    #[test]
    fn local_dev_plan_is_the_production_plan_without_namespaces() {
        let policy = SandboxPolicy::for_worker(DEFAULT_LIMITS);
        let prod = SpawnPlan::from_policy(&policy, &paths(), "w").unwrap();
        let dev = SpawnPlan::local_dev(&policy, &paths(), "w").unwrap();
        assert!(dev.unimplemented().is_empty());
        assert_eq!(
            dev.controls().iter().copied().collect::<Vec<_>>(),
            IMPLEMENTED.to_vec()
        );
        assert_eq!(dev.clone_flags(), libc::CLONE_PIDFD as u64);
        assert_eq!(dev.seccomp.len(), prod.seccomp.len());
        assert!(
            dev.seccomp
                .iter()
                .zip(&prod.seccomp)
                .all(|(a, b)| (a.code, a.jt, a.jf, a.k) == (b.code, b.jt, b.jf, b.k))
        );
        assert_eq!(dev.landlock, prod.landlock);
        assert_eq!(dev.rlimits, prod.rlimits);
        assert_eq!(dev.argv, prod.argv);
        assert_eq!(
            LOCAL_DEV_LABEL,
            "local development, never isolation evidence"
        );
    }

    /// The in-unit plan (SEAM-16 §12.2 R-16): the production seccomp program and rlimits, the implemented controls,
    /// no namespace flag (the unit made them), and Landlock rules for the runtime libraries only: DENY no package or
    /// scratch rule (no path crosses into the unit), PRESERVE read and execute beneath each library directory.
    #[test]
    fn in_unit_plan_keeps_seccomp_and_grants_only_the_libraries() {
        use super::super::landlock::{EXECUTE, READ_FILE, WRITE_FILE};
        let policy = SandboxPolicy::for_worker(DEFAULT_LIMITS);
        let prod = SpawnPlan::from_policy(&policy, &paths(), "w").unwrap();
        let libs: Vec<PathBuf> = vec!["/lib".into(), "/usr/lib".into()];
        let unit = SpawnPlan::in_unit(&policy, &libs, "w").unwrap();
        assert!(unit.unimplemented().is_empty());
        assert_eq!(unit.clone_flags(), libc::CLONE_PIDFD as u64);
        assert!(
            unit.seccomp
                .iter()
                .zip(&prod.seccomp)
                .all(|(a, b)| (a.code, a.jt, a.jf, a.k) == (b.code, b.jt, b.jf, b.k))
                && unit.seccomp.len() == prod.seccomp.len()
        );
        assert_eq!(unit.rlimits, prod.rlimits);
        let got: Vec<&PathBuf> = unit.landlock.iter().map(|r| &r.path).collect();
        assert_eq!(got, libs.iter().collect::<Vec<_>>());
        for r in &unit.landlock {
            assert_eq!(r.access & (EXECUTE | READ_FILE), EXECUTE | READ_FILE);
            assert_eq!(r.access & WRITE_FILE, 0);
        }
    }

    /// T2-16 (design note §6): each path gets the rights SEAM-16 §3.21 states, "read and execute beneath the package
    /// tree and the runtime-library set, read and write beneath scratch, nothing else". The expectations are written
    /// from that sentence with the kernel's right bits, never from `landlock::access` (the code under test).
    #[test]
    fn landlock_rules_bind_each_path_to_its_rights() {
        use super::super::landlock::{EXECUTE, HANDLED_V1, READ_DIR, READ_FILE, WRITE_FILE};
        let paths = WorkerPaths {
            package: "/pkg".into(),
            libraries: vec![
                "/lib/aarch64-linux-gnu".into(),
                "/usr/lib/aarch64-linux-gnu".into(),
            ],
            scratch: "/scratch".into(),
        };
        let p = SpawnPlan::from_policy(&SandboxPolicy::for_worker(DEFAULT_LIMITS), &paths, "w")
            .unwrap();
        let rights = |path: &str| -> Vec<u64> {
            p.landlock
                .iter()
                .filter(|r| r.path == std::path::Path::new(path))
                .map(|r| r.access)
                .collect()
        };
        // "nothing else": exactly one rule per path, and no other path
        let mut got: Vec<_> = p.landlock.iter().map(|r| r.path.clone()).collect();
        got.sort();
        let mut want: Vec<PathBuf> = [
            "/pkg",
            "/lib/aarch64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
            "/scratch",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        want.sort();
        assert_eq!(got, want);
        let read_execute = EXECUTE | READ_FILE | READ_DIR;
        for path in [
            "/pkg",
            "/lib/aarch64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
        ] {
            let r = rights(path);
            assert_eq!(r.len(), 1, "{path}");
            // PRESERVE: read and execute
            assert_eq!(r[0] & (EXECUTE | READ_FILE), EXECUTE | READ_FILE, "{path}");
            // DENY: no right beyond read and execute (no write, remove or create)
            assert_eq!(r[0] & HANDLED_V1 & !read_execute, 0, "{path}: {:#x}", r[0]);
        }
        let s = rights("/scratch");
        assert_eq!(s.len(), 1);
        // PRESERVE: read and write; DENY: never execute
        assert_eq!(s[0] & (READ_FILE | WRITE_FILE), READ_FILE | WRITE_FILE);
        assert_eq!(s[0] & EXECUTE, 0, "{:#x}", s[0]);
    }

    #[test]
    fn weakened_policy_is_refused() {
        let mut pol = SandboxPolicy::for_worker(DEFAULT_LIMITS);
        pol.namespaces.retain(|n| *n != Namespace::Net);
        assert!(matches!(
            SpawnPlan::from_policy(&pol, &paths(), "w"),
            Err(PlanError::Policy(PolicyError::MissingNamespace(
                Namespace::Net
            )))
        ));
        assert!(
            SpawnPlan::from_policy(&SandboxPolicy::for_worker(DEFAULT_LIMITS), &paths(), "w")
                .is_ok()
        );
    }
}
