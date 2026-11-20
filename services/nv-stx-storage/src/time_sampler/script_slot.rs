//! SEAM-06 test-clock slice (c): the one development test-clock script this storage process holds, shared by the time
//! sampler (which reads it for an admitted `development_test_clock` source) and the request path (the agent's
//! `system.time.test_clock_script` operation, `crate::scc_metadata::test_clock_script`, which installs, reads and
//! clears it).
//!
//! - **Bound to one development epoch.** A script is installed only while this node's own mode, read from
//!   [`NodeStateSource`] at the install, is `Development` at exactly the epoch the request names; an unreadable mode
//!   refuses (fail closed). Every later read checks again, and a script whose epoch is not the active one now is
//!   dropped at that read, so a script set in epoch N never reads in a production mode or in epoch N + 1.
//! - **Not persisted.** It lives in this process only: a restart, an epoch end and production re-entry (the agent's
//!   clear) each leave no script.
//! - **Bounds.** The script is built through `nv_stx_locks::time::test_clock::Script::new`, the one constructor and
//!   the one set of bounds; a step's `at_ms` counts from the install's `CLOCK_BOOTTIME`.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use nv_stx_locks::time::test_clock::{Script, ScriptError, Step};
use nv_stx_types::generation::DevelopmentEpoch;

use crate::node_mode::NodeState;

/// This node's mode and development epoch now; `None` when they cannot be read (a set is then refused).
pub(crate) type NodeStateSource = Arc<dyn Fn() -> Option<NodeState> + Send + Sync>;

const NS_PER_MS: u64 = 1_000_000;

/// One step as the agent sent it: `at_ms` after the install.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SpecStep {
    pub(crate) at_ms: u64,
    pub(crate) jump_ms: i64,
}

/// A script as the agent sent it (what a read answers).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScriptSpec {
    pub(crate) offset_ms: i64,
    pub(crate) uncertainty_ms: u32,
    pub(crate) steps: Vec<SpecStep>,
}

impl ScriptSpec {
    /// The script installed at boottime `base_ns`.
    ///
    /// # Errors
    /// [`Refused::Invalid`]: a step instant past the boottime range, or any bound `Script::new` refuses.
    fn script_at(&self, base_ns: u64) -> Result<Script, Refused> {
        let steps = self
            .steps
            .iter()
            .map(|s| {
                s.at_ms
                    .checked_mul(NS_PER_MS)
                    .and_then(|ns| base_ns.checked_add(ns))
                    .map(|at_boottime_ns| Step {
                        at_boottime_ns,
                        delta_ms: s.jump_ms,
                    })
                    .ok_or(Refused::Invalid(ScriptError::OutOfRange))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Script::new(self.offset_ms, self.uncertainty_ms, steps).map_err(Refused::Invalid)
    }
}

/// Why an install was refused; nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// This node is not in an active development epoch, or its mode cannot be read.
    NoActiveEpoch,
    /// This node's active epoch is not the request's.
    EpochMismatch { active: DevelopmentEpoch },
    /// The script breaks a bound.
    Invalid(ScriptError),
}

struct Installed {
    epoch: DevelopmentEpoch,
    /// What a read answers (`None` only for a test's raw install).
    spec: Option<ScriptSpec>,
    script: Script,
}

/// The slot (module docs).
pub(crate) struct ScriptSlot {
    node: NodeStateSource,
    installed: Mutex<Option<Installed>>,
}

impl ScriptSlot {
    /// An empty slot over this node's mode as `node` reads it.
    pub(crate) fn new(node: NodeStateSource) -> Self {
        Self {
            node,
            installed: Mutex::new(None),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Installed>> {
        self.installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The active development epoch now: `Some` only in `Development` with the mode read.
    pub(crate) fn active_epoch(&self) -> Option<DevelopmentEpoch> {
        (self.node)()
            .filter(|n| n.development_epoch_active())
            .map(|n| n.epoch)
    }

    /// The slot with any script of an epoch that is not the active one now dropped.
    fn live(&self) -> MutexGuard<'_, Option<Installed>> {
        let active = self.active_epoch();
        let mut g = self.lock();
        if let Some(i) = g.as_ref()
            && Some(i.epoch) != active
        {
            // SEAM-06 INV-LK-47: the epoch ended (or the mode is unreadable): the script is never carried over
            tracing::info!(
                script_epoch = i.epoch.get(),
                active_epoch = active.map(DevelopmentEpoch::get),
                "storage: the development test-clock script's epoch is not active; the script is dropped"
            );
            *g = None;
        }
        g
    }

    /// Installs `spec` for `epoch` at boottime `boottime_ns`, replacing any script.
    ///
    /// # Errors
    /// [`Refused`]; nothing changed.
    pub(crate) fn install(
        &self,
        epoch: DevelopmentEpoch,
        spec: ScriptSpec,
        boottime_ns: u64,
    ) -> Result<(), Refused> {
        // SEAM-06 INV-LK-47: storage's own mode decides, read now; no epoch, or an unreadable mode, refuses
        let active = self.active_epoch().ok_or(Refused::NoActiveEpoch)?;
        if active != epoch {
            return Err(Refused::EpochMismatch { active });
        }
        let script = spec.script_at(boottime_ns)?;
        let mut g = self.live();
        *g = Some(Installed {
            epoch,
            spec: Some(spec),
            script,
        });
        Ok(())
    }

    /// The script installed in the active epoch, as sent, with that epoch.
    pub(crate) fn current(&self) -> Option<(DevelopmentEpoch, ScriptSpec)> {
        let g = self.live();
        g.as_ref()
            .and_then(|i| i.spec.clone().map(|s| (i.epoch, s)))
    }

    /// The script the sampler reads, only in its active epoch.
    pub(crate) fn script(&self) -> Option<Script> {
        self.live().as_ref().map(|i| i.script.clone())
    }

    /// Removes the script; whether one was held.
    pub(crate) fn clear(&self) -> bool {
        self.lock().take().is_some()
    }

    /// A test's raw install (slice (b)'s setter): `script` under the active epoch (or the first), with no checks; read
    /// only while that epoch is active.
    #[cfg(test)]
    pub(crate) fn put_raw(&self, script: Option<Script>) {
        let epoch = self.active_epoch().unwrap_or(DevelopmentEpoch::FIRST);
        *self.lock() = script.map(|script| Installed {
            epoch,
            spec: None,
            script,
        });
    }
}
