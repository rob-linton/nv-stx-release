//! In-process renewal of the `agent.mgmt` leaf (XO MAJOR of 18 November 2026; SEAM-13 §3.12 profile `mgmt`; SEAM-17
//! owner nv-stx3's ruling of 18 November 2026).
//!
//! The agent issues `[MTK leaf, MK certificate]` at start from the system clock (no SEAM-06 trusted time in the agent).
//! After the 18 November power cycle the card started on a clock about 113 days behind: the leaf was minted for 28 July
//! (valid to 27 August), chrony
//! then stepped the clock, and the leaf served expired until an operator restarted the agent. Nothing renewed the leaf
//! in-process either, so any agent up longer than `MGMT_LEAF_LIFETIME_S` (30 days) lost management TLS the same way.
//!
//! The agent never refuses to start, mint or serve because of its clock. Instead [`Renewer`] runs every [`TICK`] and
//! re-mints whenever the leaf it serves does not fit the clock it reads now ([`why_renew`]):
//! - the clock is before the leaf's notBefore (a backward step, or a leaf minted on a clock that was ahead);
//! - the clock is past RN-7's renewal point, `notBefore + 0.6 × lifetime` (the same rule as the console credential,
//!   [`super::console_channel::scheduled_renewal_s`]); a clock past notAfter is past it too;
//! - the wall clock stepped since the last tick: its move differs from the monotonic clock's by more than
//!   [`STEP_TOLERANCE_MS`].
//!
//! A re-mint is the start's own issuance ([`super::identity::issue`], a fresh `MTK` per issuance, SEAM-13 INV-ID-54)
//! under the same `MK`, so the `(NodeId, fingerprint)` pin every client holds is unchanged; the new chain is swapped
//! into [`MgmtLeaf`], which both `agent.mgmt` server configurations resolve on every handshake, and the public
//! `mgmt-ca.pem` is rewritten. One `warn` per re-mint. A failed issuance keeps the current leaf and retries at the next
//! tick. A replaced `MTK` is destroyed only after [`RETIRE_GRACE`], far longer than a handshake may last
//! ([`super::listener::HANDSHAKE_TIMEOUT`]): a handshake that resolved the old chain still signs with its key.

use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use nv_stx_identity::cert::{MGMT_LEAF_LIFETIME_S, MgmtSan, SKEW_S};
use nv_stx_identity::keystore::KeyStoreError;
use nv_stx_identity::tls::mgmt::mgmt_certified_key;
use nv_stx_net::tls::NodeCertSource;
use nv_stx_types::id::NodeId;
use rustls::sign::CertifiedKey;

use super::clock_watch::ClockWatch;
use super::console_channel::scheduled_renewal_s;
use super::identity::{self, IdentityError, NodeIdentity};
use super::listener::HANDSHAKE_TIMEOUT;
use crate::identity_floors::Keys;

/// How often the leaf is checked against the clock (SEAM-17 ruling: at most 60 s).
pub(crate) const TICK: Duration = Duration::from_secs(30);
/// A wall-clock move this much larger or smaller than the monotonic clock's between two ticks is a step.
pub(crate) const STEP_TOLERANCE_MS: u64 = 1_000;
/// RN-7's renewal fraction for the leaf, in thousandths of its lifetime.
pub(crate) const RENEW_FRACTION_PM: u64 = 600;
/// How long a replaced `MTK` stays in the key store: a handshake that resolved the old chain signs with it.
pub(crate) const RETIRE_GRACE: Duration = Duration::from_secs(120);
const _: () = assert!(RETIRE_GRACE.as_secs() >= 4 * HANDSHAKE_TIMEOUT.as_secs());
const _: () = assert!(TICK.as_secs() <= 60);

/// The `agent.mgmt` chain both server configurations resolve on every handshake (SEAM-12 `NodeCertSource`).
#[derive(Debug)]
pub(crate) struct MgmtLeaf(RwLock<Arc<CertifiedKey>>);

impl MgmtLeaf {
    /// A slot serving `certified` until a re-mint replaces it.
    pub(crate) fn new(certified: Arc<CertifiedKey>) -> Arc<Self> {
        Arc::new(Self(RwLock::new(certified)))
    }

    /// The chain served now.
    pub(crate) fn get(&self) -> Arc<CertifiedKey> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn set(&self, certified: Arc<CertifiedKey>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = certified;
    }
}

impl NodeCertSource for MgmtLeaf {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        Some(self.get())
    }
}

/// Why a leaf is re-minted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// The clock is before the leaf's notBefore.
    BeforeNotBefore,
    /// The clock is past RN-7's renewal point (or past notAfter).
    PastRenewal,
    /// The wall clock stepped since the last tick.
    ClockStep,
}

/// The validity window `[notBefore, notAfter]` of a leaf issued at `issued_at_s` (`cert::issue_mgmt_chain`'s own
/// constants).
pub(crate) fn window(issued_at_s: u64) -> (u64, u64) {
    (
        issued_at_s.saturating_sub(SKEW_S),
        issued_at_s.saturating_add(MGMT_LEAF_LIFETIME_S),
    )
}

/// Whether a leaf issued at `issued_at_s` must be re-minted at `now_s`, and why; `stepped` is the step detector's
/// verdict for this tick. `None` keeps the leaf.
pub(crate) fn why_renew(now_s: u64, issued_at_s: u64, stepped: bool) -> Option<Why> {
    let (not_before, not_after) = window(issued_at_s);
    if now_s < not_before {
        return Some(Why::BeforeNotBefore);
    }
    if now_s >= scheduled_renewal_s(not_before, not_after, RENEW_FRACTION_PM) {
        return Some(Why::PastRenewal);
    }
    stepped.then_some(Why::ClockStep)
}

/// Detects a wall-clock step: between two observations the wall clock and the monotonic clock must move alike.
/// `Instant` is `CLOCK_MONOTONIC`, which stops while the system is suspended; the card never suspends, and a resume
/// read as a step only re-mints once, which is harmless.
#[derive(Debug, Default)]
pub(crate) struct StepDetector {
    last: Option<(u64, Instant)>,
}

impl StepDetector {
    /// Records `(wall_ms, mono)` and returns the step since the previous observation, if the wall clock stepped: how
    /// far it moved beyond the monotonic clock, in ms (negative backward).
    pub(crate) fn observe(&mut self, wall_ms: u64, mono: Instant) -> Option<i64> {
        let step = self.last.and_then(|(w, m)| {
            let wall = i128::from(wall_ms) - i128::from(w);
            let mono =
                i128::try_from(mono.saturating_duration_since(m).as_millis()).unwrap_or(i128::MAX);
            let d = wall.saturating_sub(mono);
            (d.unsigned_abs() > u128::from(STEP_TOLERANCE_MS))
                .then(|| i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX }))
        });
        self.last = Some((wall_ms, mono));
        step
    }
}

/// Re-mints the `agent.mgmt` leaf when it no longer fits the clock (module doc).
pub(crate) struct Renewer {
    keys: Keys,
    node_id: NodeId,
    sans: Vec<MgmtSan>,
    ca_file: PathBuf,
    leaf: Arc<MgmtLeaf>,
    issued_at_s: u64,
    mtk_name: String,
    /// Replaced `MTK` names and when they were replaced, destroyed after [`RETIRE_GRACE`].
    retired: Vec<(String, Instant)>,
    steps: StepDetector,
    /// Whether the last attempt failed (its `warn` is not repeated every tick).
    failing: bool,
    /// Fed every tick for readiness `management.clock` (R40); `None` in tests that do not need it.
    clock: Option<Arc<ClockWatch>>,
}

impl std::fmt::Debug for Renewer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // public material only (SEAM-13 INV-ID-14)
        f.debug_struct("Renewer")
            .field("node_id", &self.node_id.to_text())
            .field("issued_at_s", &self.issued_at_s)
            .field("mtk_name", &self.mtk_name)
            .finish_non_exhaustive()
    }
}

impl Renewer {
    /// The renewer of `node`'s leaf, issued at start for `sans`.
    pub(crate) fn new(node: &NodeIdentity, sans: Vec<MgmtSan>) -> Self {
        Self {
            keys: node.keys.clone(),
            node_id: node.node_id,
            sans,
            ca_file: node.ca_file.clone(),
            leaf: Arc::clone(&node.leaf),
            issued_at_s: node.issued_at_s,
            mtk_name: node.mtk_name.clone(),
            retired: Vec::new(),
            steps: StepDetector::default(),
            failing: false,
            clock: None,
        }
    }

    /// This renewer, also feeding `clock` every tick.
    pub(crate) fn with_clock(mut self, clock: Arc<ClockWatch>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// When the served leaf expires (Unix s).
    pub(crate) fn not_after_s(&self) -> u64 {
        window(self.issued_at_s).1
    }

    /// When the served leaf was issued (Unix s).
    #[cfg(test)]
    pub(crate) fn issued_at_s(&self) -> u64 {
        self.issued_at_s
    }

    /// One check at wall time `wall_ms` (Unix ms) and monotonic time `mono`: destroys `MTK`s retired more than
    /// [`RETIRE_GRACE`] ago, then re-mints if [`why_renew`] says so. Returns the reason of a re-mint that succeeded.
    pub(crate) fn tick(&mut self, wall_ms: u64, mono: Instant) -> Option<Why> {
        self.destroy_retired(mono);
        let step = self.steps.observe(wall_ms, mono);
        let now_s = wall_ms / 1_000;
        let renewed = why_renew(now_s, self.issued_at_s, step.is_some())
            .and_then(|why| self.renew(why, now_s, mono));
        if let Some(clock) = &self.clock {
            clock.observe(wall_ms, step, self.not_after_s());
        }
        renewed
    }

    /// Re-mints for `why` at `now_s`; the reason when it succeeded.
    fn renew(&mut self, why: Why, now_s: u64, mono: Instant) -> Option<Why> {
        match self.remint(now_s) {
            Ok(name) => {
                let old = std::mem::replace(&mut self.mtk_name, name);
                self.retired.push((old, mono));
                let (was_before, was_after) = window(self.issued_at_s);
                self.issued_at_s = now_s;
                let (not_before, not_after) = window(now_s);
                self.failing = false;
                tracing::warn!(
                    reason = ?why,
                    was_not_before = was_before,
                    was_not_after = was_after,
                    not_before,
                    not_after,
                    "agent.mgmt: the management leaf no longer fitted the clock and was re-minted under the same MK \
                     (no restart; the pin is unchanged)"
                );
                Some(why)
            }
            Err(e) => {
                if !self.failing {
                    tracing::warn!(reason = ?why, error = %e, "agent.mgmt: re-minting the management leaf failed; \
                                   the current leaf stays and the next tick retries");
                }
                self.failing = true;
                None
            }
        }
    }

    /// Issues a fresh chain at `now_s`, swaps it in and rewrites the public `MK` certificate. Returns the new `MTK` name.
    fn remint(&self, now_s: u64) -> Result<String, IdentityError> {
        let (chain, name) = identity::issue(self.keys.as_ref(), &self.node_id, &self.sans, now_s)?;
        let mk_cert = chain.get(1).cloned().ok_or(IdentityError::Tls(
            nv_stx_identity::tls::TlsConfigError::ChainShape,
        ))?;
        let certified =
            mgmt_certified_key(chain, self.keys.clone(), &name).map_err(IdentityError::Tls)?;
        self.leaf.set(Arc::new(certified));
        // the MK key is unchanged, so a stale copy of the file names the same pin; a failed rewrite is logged only
        if let Err(e) = identity::write_public(
            &self.ca_file,
            identity::pem_certificate(&mk_cert).as_bytes(),
        ) {
            tracing::warn!(error = %e, "agent.mgmt: the re-minted MK certificate could not be written to mgmt-ca.pem");
        }
        Ok(name)
    }

    /// Destroys the `MTK`s replaced at least [`RETIRE_GRACE`] before `mono`; one that cannot be destroyed is retried.
    fn destroy_retired(&mut self, mono: Instant) {
        let keys = &self.keys;
        self.retired.retain(|(name, at)| {
            if mono.saturating_duration_since(*at) < RETIRE_GRACE {
                return true;
            }
            match keys.destroy(name) {
                Ok(()) | Err(KeyStoreError::NotFound) => false,
                Err(e) => {
                    tracing::warn!(error = %e, "agent.mgmt: a replaced MTK could not be destroyed; retried later");
                    true
                }
            }
        });
    }

    /// The `MTK` names replaced and not yet destroyed.
    #[cfg(test)]
    pub(crate) fn retired_names(&self) -> Vec<String> {
        self.retired.iter().map(|(n, _)| n.clone()).collect()
    }
}

/// The wall clock in Unix ms, `None` before 1970.
#[allow(
    clippy::disallowed_methods,
    reason = "XO MAJOR 18 Nov 2026: the mgmt leaf is checked against the system clock it was minted from; no SEAM-06 \
              trusted time in the agent yet, and the agent never refuses on its clock"
)]
fn wall_ms() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
}

/// Runs `renewer` on its own thread for the process's life.
///
/// # Errors
/// The thread could not be spawned.
pub(crate) fn spawn(mut renewer: Renewer) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("mgmt-leaf-renew".to_owned())
        .spawn(move || {
            loop {
                std::thread::sleep(TICK);
                if let Some(w) = wall_ms() {
                    let _ = renewer.tick(w, Instant::now());
                }
            }
        })
        .map(|_| ())
}

#[cfg(test)]
mod tests;
