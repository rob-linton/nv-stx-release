//! The card's `dev.faults.arm` over `nvcc/1` (WP-D1-11; per SEAM-17 §3.18.4 and §3.18.6): validate one named
//! failpoint and, in a `dev-failpoints` build only, arm it in the in-memory [`FaultRegistry`].
//!
//! The §3.12 checks have already passed ([`super::delegation::SessionAuth::authorize`]): `channel.dev` on a `pdk`
//! binding, group `dev` delegated (the card has no finer `faults` permission than that group), the development binding
//! naming this card, this binding generation and the current `Development` epoch, and an `operation_key` (a
//! mutation). [`arm`] then runs, in order, with nothing armed and nothing written before a refusal:
//!
//! 1. the body decodes ([`DevFaultArm::decode`]: every form and bound but the two below), else
//!    `ERR_MALFORMED_MESSAGE`;
//! 2. the target: `target.node_id` is this card, which check 8 made the development binding's node too, else
//!    `CON_TARGET_MISMATCH` (an unpinned card);
//! 3. the lifetime: `expires_ms` 1-3 600 000 and `max_hits` 1-1 000 000, else `ERR_MALFORMED_MESSAGE`; the deadline is
//!    the card's monotonic clock at receipt + `expires_ms`, never wall time;
//! 4. the failpoint form, `<domain>.<step>.<point>` (the console's validator, [`valid_failpoint`]), else
//!    `ERR_MALFORMED_MESSAGE`;
//! 5. arming. A build without `dev-failpoints` (production and default) answers `ERR_UNSUPPORTED` (kind
//!    `unsupported_feature`, per SEAM-17 §3.18.6), so the refusals above are the same on both builds. A
//!    `dev-failpoints` build re-reads the mode under the development-mode state's read lock (`Development` at the
//!    request's epoch, else `CON_MODE_EPOCH_STALE`) and, under that lock, arms the fault in the registry
//!    ([`FaultRegistry`]).
//!
//! Nothing is journalled or audited: the registry is process memory (SEAM-17 and SEAM-18 name no arming audit kind;
//! SEAM-18's `dev.fault.injected` is a hit, which a later slice records when failpoint sites consult the registry).
//!
//! **The registry** (`dev-failpoints` only): at most `MAX_ARMED` (64) live entries (one more is `ERR_LIMIT_EXCEEDED`),
//! keyed by (development session, console `seq`). A repeat with the same key and the same fault answers the same
//! entry and changes nothing; the same key with another fault is `ERR_IDEMPOTENCY_KEY_REUSED`. An entry ends at its
//! monotonic deadline or after `max_hits` hits; an ended entry is gone, so a later arm under its key arms afresh. The
//! development-mode state clears the registry at every mode transition, under its write lock
//! ([`crate::devmode::DevMode`]), and a restart starts empty. Session stop (the console's `D/stop`) does not reach the
//! card yet.
//!
//! Logs: one info per armed fault (failpoint, seq, lifetime); a warn per limit refusal. No body, key or token.

use tokio::time::Instant;

use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelRequest, DevBinding, DevFaultArm, DevFaultArmed, valid_failpoint,
};
use nv_stx_errors::{ErrorCode, con, err};
use nv_stx_types::id::NodeId;

use crate::devmode::DevMode;

/// The most live entries the registry holds.
#[cfg(feature = "dev-failpoints")]
pub(crate) const MAX_ARMED: usize = 64;

/// `dev.faults.arm` of `req` (received at `received`, handled at `now`) on the card `node`, after the §3.12 checks
/// (module doc).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`, `CON_TARGET_MISMATCH`, `ERR_UNSUPPORTED` (no `dev-failpoints`), and in a `dev-failpoints`
/// build `CON_MODE_EPOCH_STALE`, `CON_REQUEST_EXPIRED` (the deadline passed before the arm), `ERR_LIMIT_EXCEEDED`,
/// `ERR_IDEMPOTENCY_KEY_REUSED`; nothing is armed.
pub(crate) fn arm(
    req: &ChannelRequest,
    received: Instant,
    now: Instant,
    node: NodeId,
    devmode: Option<&DevMode>,
) -> Result<DevFaultArmed, ErrorCode> {
    let dev = req.dev.as_ref().ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let BodyDescriptor::Inline(body) = &req.body else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    let fault = DevFaultArm::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    // the target: this card (check 8 made the development binding's node this card too)
    if fault.target.node_id != node || fault.target.node_id != dev.node_id {
        return Err(con::CON_TARGET_MISMATCH);
    }
    // the lifetime: bounded, ≤ 1 h; expires_ms 0 is a lifetime already spent at receipt
    if !fault.lifetime.within_bounds() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // the failpoint form
    if !valid_failpoint(&fault.failpoint) {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    arm_checked(fault, dev, received, now, devmode)
}

/// Per SEAM-17 §3.18.6: a build without `dev-failpoints` rejects arming with kind `unsupported_feature`.
#[cfg(not(feature = "dev-failpoints"))]
fn arm_checked(
    _fault: DevFaultArm,
    _dev: &DevBinding,
    _received: Instant,
    _now: Instant,
    _devmode: Option<&DevMode>,
) -> Result<DevFaultArmed, ErrorCode> {
    Err(err::ERR_UNSUPPORTED)
}

/// Arms `fault` under the development-mode state's read lock, so no transition (which clears the registry under the
/// write lock) lands between the mode check and the insert.
#[cfg(feature = "dev-failpoints")]
fn arm_checked(
    fault: DevFaultArm,
    dev: &DevBinding,
    received: Instant,
    now: Instant,
    devmode: Option<&DevMode>,
) -> Result<DevFaultArmed, ErrorCode> {
    use nv_stx_config::devmode::NodeMode;
    use nv_stx_console_proto::envelope::FaultArmState;

    let dm = devmode.ok_or(con::CON_MODE_EPOCH_STALE)?;
    let cell = dm.read();
    if cell.mode != NodeMode::Development || cell.epoch.get() != dev.development_epoch.get() {
        return Err(con::CON_MODE_EPOCH_STALE);
    }
    let deadline = received + std::time::Duration::from_millis(fault.lifetime.expires_ms);
    let key = ArmKey {
        dev_session: *dev.dev_session_id.as_bytes(),
        seq: fault.seq.get(),
    };
    let (failpoint, seq, lifetime) = (fault.failpoint.clone(), fault.seq.get(), fault.lifetime);
    let (armed, fresh) = dm.faults().arm(key, fault, deadline, now)?;
    drop(cell);
    if fresh {
        tracing::info!(
            f.failpoint = failpoint.as_str(),
            f.seq = seq,
            f.max_hits = lifetime.max_hits,
            f.expires_ms = lifetime.expires_ms,
            f.armed_id = armed.armed_id.get(),
            "dev.faults.arm: failpoint armed"
        );
    }
    Ok(DevFaultArmed {
        armed_id: armed.armed_id,
        expires_in_ms: u64::try_from(armed.deadline.saturating_duration_since(now).as_millis())
            .unwrap_or(u64::MAX),
        state: FaultArmState::Armed,
        critical_keys: Vec::new(),
    })
}

/// A registry key: the development session (key 14.4) and the console's `seq` in it.
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ArmKey {
    pub(crate) dev_session: [u8; 16],
    pub(crate) seq: u32,
}

/// One armed fault.
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Armed {
    /// Unique within the agent process.
    pub(crate) armed_id: std::num::NonZeroU64,
    /// The fault as armed (critical keys dropped).
    pub(crate) fault: DevFaultArm,
    /// The monotonic deadline: receipt + `expires_ms`.
    pub(crate) deadline: Instant,
    /// Hits so far (a later slice's failpoint sites count them; [`FaultRegistry::hit`]).
    pub(crate) hits: u64,
}

#[cfg(feature = "dev-failpoints")]
#[derive(Debug, Default)]
struct Inner {
    entries: std::collections::BTreeMap<ArmKey, Armed>,
    last_id: u64,
}

#[cfg(feature = "dev-failpoints")]
impl Inner {
    /// Drops every entry past its deadline or its `max_hits`.
    fn purge(&mut self, now: Instant) {
        self.entries
            .retain(|_, a| now < a.deadline && a.hits < a.fault.lifetime.max_hits);
    }
}

/// The card's armed failpoints (module doc). A build without `dev-failpoints` holds none: the type has no storage
/// and nothing can arm into it.
#[derive(Debug, Default)]
pub(crate) struct FaultRegistry {
    #[cfg(feature = "dev-failpoints")]
    inner: std::sync::Mutex<Inner>,
}

impl FaultRegistry {
    /// Empties the registry (a mode transition); the number of entries dropped.
    pub(crate) fn clear(&self) -> usize {
        #[cfg(feature = "dev-failpoints")]
        {
            let mut g = self.lock();
            let n = g.entries.len();
            g.entries.clear();
            n
        }
        #[cfg(not(feature = "dev-failpoints"))]
        {
            0
        }
    }

    /// Drops every entry the development session `dev_session` armed (`dev.workspace.reset|reseed`); the number
    /// dropped. Other sessions' entries stay.
    pub(crate) fn clear_session(&self, dev_session: [u8; 16]) -> usize {
        #[cfg(feature = "dev-failpoints")]
        {
            let mut g = self.lock();
            let before = g.entries.len();
            g.entries.retain(|k, _| k.dev_session != dev_session);
            before - g.entries.len()
        }
        #[cfg(not(feature = "dev-failpoints"))]
        {
            let _ = dev_session;
            0
        }
    }

    /// The live entries at `now`.
    #[cfg(test)]
    pub(crate) fn len(&self, now: Instant) -> usize {
        #[cfg(feature = "dev-failpoints")]
        {
            let mut g = self.lock();
            g.purge(now);
            g.entries.len()
        }
        #[cfg(not(feature = "dev-failpoints"))]
        {
            let _ = now;
            0
        }
    }

    #[cfg(feature = "dev-failpoints")]
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // every mutation is one map operation, so a poisoned lock still holds a whole map
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Arms `fault` under `key` with `deadline`, at `now`: the entry and whether it is new (`false`: the repeat of the
    /// same arm, nothing changed). Call only under the development-mode state's read lock, after the mode check.
    ///
    /// # Errors
    /// `ERR_IDEMPOTENCY_KEY_REUSED` (the key holds another fault), `CON_REQUEST_EXPIRED` (`deadline` has passed),
    /// `ERR_LIMIT_EXCEEDED` ([`MAX_ARMED`] live entries); nothing changed.
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn arm(
        &self,
        key: ArmKey,
        mut fault: DevFaultArm,
        deadline: Instant,
        now: Instant,
    ) -> Result<(Armed, bool), ErrorCode> {
        fault.critical_keys.clear();
        let mut g = self.lock();
        g.purge(now);
        if let Some(a) = g.entries.get(&key) {
            return if a.fault == fault {
                Ok((a.clone(), false))
            } else {
                Err(err::ERR_IDEMPOTENCY_KEY_REUSED)
            };
        }
        if deadline <= now {
            return Err(con::CON_REQUEST_EXPIRED);
        }
        if g.entries.len() >= MAX_ARMED {
            tracing::warn!(
                f.limit = MAX_ARMED,
                "dev.faults.arm: the armed registry is full"
            );
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        let id = g
            .last_id
            .checked_add(1)
            .and_then(std::num::NonZeroU64::new)
            .ok_or(err::ERR_LIMIT_EXCEEDED)?;
        g.last_id = id.get();
        let a = Armed {
            armed_id: id,
            fault,
            deadline,
            hits: 0,
        };
        g.entries.insert(key, a.clone());
        Ok((a, true))
    }

    /// One hit of the entry under `key` at `now`, for the failpoint sites a later slice hooks: whether it is armed
    /// (live) now; the hit that reaches `max_hits` ends it.
    #[cfg(feature = "dev-failpoints")]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn hit(&self, key: &ArmKey, now: Instant) -> bool {
        let mut g = self.lock();
        g.purge(now);
        let Some(a) = g.entries.get_mut(key) else {
            return false;
        };
        a.hits = a.hits.saturating_add(1);
        if a.hits >= a.fault.lifetime.max_hits {
            g.entries.remove(key);
        }
        true
    }

    /// The live entry under `key` at `now`.
    #[cfg(all(test, feature = "dev-failpoints"))]
    pub(crate) fn get(&self, key: &ArmKey, now: Instant) -> Option<Armed> {
        let mut g = self.lock();
        g.purge(now);
        g.entries.get(key).cloned()
    }
}
