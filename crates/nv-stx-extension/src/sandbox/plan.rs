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
}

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
