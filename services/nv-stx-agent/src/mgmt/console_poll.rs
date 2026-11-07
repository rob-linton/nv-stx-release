//! The redeem poller (MASTER_PLAN §9.4.19 task 1, WP-D0-09 slice 3b; SEAM-23 §3.4.4): after the console's `201` is
//! sealed into the claim (batch 2), one task per card polls `POST /v1/system/device-authorizations/{dz}/redeem` until
//! the console answers for good, then the card activates the binding or fails the claim
//! ([`super::console::ConsoleHost::activate`], [`super::console::ConsoleHost::fail`]).
//!
//! - **One poller per card.** It runs on the agent's long-lived runtime ([`tokio::runtime::Handle`] held by the host),
//!   never on a request's. A new register aborts the running one when it raises the floor (the old binding is then
//!   superseded and stays pending); every attempt first re-checks that its binding and claim are still the current
//!   ones (`still_current`), under the host's locks, and stops quietly if not.
//! - **No lock across an await.** The checks and the batches are synchronous; the sleep and the console exchange hold
//!   nothing.
//! - **Timing** ([`PollTiming`]): the interval is the `201`'s `interval` clamped to 5-60 units (5 units on resume);
//!   `slow_down` and every transient answer add 5 units, up to 60. The give-up point is the authorization's expiry plus
//!   the grace (600 s in production): past it the claim fails `expired_local` with no further request.
//! - **`poll_seq`** = max(last + 1, the card's wall clock in Unix ms): strictly increasing within one poller, and above
//!   any seq a previous process sent (the wall clock moved on).
//! - **Secrets.** The opened seal ([`ClaimSecrets`]) lives in this task only, zeroized on drop; the device code goes
//!   from it straight into the zeroized request body. Neither it, the nonce nor the signature is ever logged.

use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::{ClaimCause, ConsoleClaimKind, IssuedFacts};
use nv_stx_identity::cert::redeem_digest;
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::tls::console::ConsolePin as TlsConsolePin;
use nv_stx_package::sha256;
use nv_stx_types::id::{
    ConsoleBindingId, DeviceAuthorizationId, EnrollmentClaimId, NodeId, RequestId,
};

use super::console::ConsoleHost;
use super::console_contact::{self, Polled, RedeemAttempt, RedeemExpect};
use super::console_seal::ClaimSecrets;

/// The smallest interval, in units (SEAM-23 §3.4.2 `interval` floor).
pub(crate) const MIN_INTERVAL: u32 = 5;
/// The largest interval, in units.
pub(crate) const MAX_INTERVAL: u32 = 60;
/// What `slow_down` and a transient answer add, in units.
pub(crate) const STEP: u32 = 5;

/// The poller's clock: one `unit` is one second in production; tests shrink it (or stretch it, to keep a poller
/// quiet). `grace` is how long past the authorization's expiry the card keeps polling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PollTiming {
    pub(crate) unit: Duration,
    pub(crate) grace: Duration,
}

impl PollTiming {
    /// The production timing: 1 s units, a 600 s grace (the slice-3 plan's give-up point).
    pub(crate) const PRODUCTION: Self = Self {
        unit: Duration::from_secs(1),
        grace: Duration::from_secs(600),
    };
}

/// The interval after `slow_down` or a transient answer.
pub(crate) fn slower(interval: u32) -> u32 {
    interval.saturating_add(STEP).min(MAX_INTERVAL)
}

/// What a poller polls for: one authorized claim of one pending binding, and what its answer is checked against. No
/// secret.
#[derive(Clone, Debug)]
pub(crate) struct PollTarget {
    pub(crate) binding_id: ConsoleBindingId,
    pub(crate) claim_id: EnrollmentClaimId,
    pub(crate) request_id: RequestId,
    pub(crate) kind: ConsoleClaimKind,
    /// The binding's key 6.
    pub(crate) g: u64,
    /// The authorized claim's rev.
    pub(crate) rev: u64,
    pub(crate) node_id: NodeId,
    /// The binding's key 2.
    pub(crate) console_url: String,
    /// The binding's pin (its identity is key 3).
    pub(crate) pin: TlsConsolePin,
    /// The binding's key 12.
    pub(crate) ceiling: Vec<ActionGroup>,
    /// The claim's keys 8-10.
    pub(crate) issued: IssuedFacts,
    /// The first interval, in units (already clamped).
    pub(crate) interval: u32,
    /// The give-up point.
    pub(crate) deadline: Instant,
}

/// Polls until a terminal answer, the give-up point, or until the target stops being current.
pub(crate) async fn run(host: Arc<ConsoleHost>, t: PollTarget, secrets: ClaimSecrets) {
    let unit = host.timing().unit;
    let Ok(mk_spki) = host.keys().public_key_spki(MK_KEY_NAME) else {
        tracing::error!("console redeem: the MK's public key cannot be read; not polling");
        return;
    };
    let Ok(dz) = DeviceAuthorizationId::from_bytes(secrets.dz) else {
        tracing::error!("console redeem: the sealed dz is not an ID; not polling");
        return;
    };
    // 0x8020 key 3 (SEAM-23 §3.5.1): SHA-256(dz ‖ request_nonce), the consumption's identity (never the nonce itself)
    let mut keyed = Vec::with_capacity(48);
    keyed.extend_from_slice(&secrets.dz);
    keyed.extend_from_slice(&secrets.request_nonce[..]);
    let request_key = sha256(&keyed);
    keyed.fill(0);
    let mut interval = t.interval.clamp(MIN_INTERVAL, MAX_INTERVAL);
    let mut last_seq = 0u64;
    loop {
        tokio::time::sleep(unit.saturating_mul(interval)).await;
        if Instant::now() >= t.deadline {
            tracing::warn!(
                binding_generation = t.g,
                "console redeem: past the authorization's expiry and grace; the claim fails"
            );
            host.fail(&t, ClaimCause::ExpiredLocal);
            return;
        }
        if !host.still_current(&t) {
            tracing::info!(
                binding_generation = t.g,
                "console redeem: the binding is no longer the current one; polling stops"
            );
            return;
        }
        // poll_seq (SEAM-23 §3.4.4): strictly increasing per authorization, and above any earlier process's seq
        let seq = last_seq.saturating_add(1).max(host.now_unix_ms());
        last_seq = seq;
        // SEAM-23 INV-CON-04: every redeem carries an MK signature over the domain-separated digest
        let digest = redeem_digest(&secrets.dz, &secrets.request_nonce, seq);
        let Ok(sig) = host.keys().sign(MK_KEY_NAME, &digest) else {
            tracing::warn!("console redeem: the MK could not sign; polling again");
            interval = slower(interval);
            continue;
        };
        let expect = RedeemExpect {
            console_url: &t.console_url,
            console_identity: &t.pin.identity,
            console_id: t.issued.console_id,
            node_id: &t.node_id,
            g: t.g,
            mk_spki: &mk_spki,
            ceiling: &t.ceiling,
            now_s: host.now_unix_ms() / 1000,
        };
        let attempt = RedeemAttempt {
            dz: &dz,
            device_code: &secrets.device_code,
            poll_seq: seq,
            sig_der: &sig,
        };
        match console_contact::redeem(&t.console_url, &t.pin, &attempt, &expect).await {
            Polled::Pending => {}
            Polled::SlowDown | Polled::Transient => interval = slower(interval),
            Polled::Terminal(cause) => {
                host.fail(&t, cause);
                return;
            }
            // a 200 the card refuses: nothing is journalled and the claim stays authorized (a restart polls again)
            Polled::Refused(code) => {
                tracing::warn!(
                    binding_generation = t.g,
                    code = code.name().unwrap_or("?"),
                    "console redeem: polling stops on a refused 200; the claim stays authorized"
                );
                return;
            }
            Polled::Redeemed(r) => {
                host.activate(&t, request_key, r);
                return;
            }
        }
    }
}

/// The give-up point of an authorization that expires at `expires_at_unix_ms`, seen at `now_unix_ms` (the resume
/// path: the card's wall clock against key 8); `None` when it has passed.
pub(crate) fn deadline_at(
    expires_at_unix_ms: u64,
    now_unix_ms: u64,
    grace: Duration,
) -> Option<Instant> {
    let grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
    let left = expires_at_unix_ms
        .saturating_add(grace_ms)
        .checked_sub(now_unix_ms)
        .filter(|ms| *ms > 0)?;
    Instant::now().checked_add(Duration::from_millis(left))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test module
    use super::*;

    /// The interval grows by 5 per slow-down or transient answer and stops at 60.
    #[test]
    fn slower_steps_by_five_up_to_sixty() {
        assert_eq!(slower(5), 10);
        assert_eq!(slower(57), 60);
        assert_eq!(slower(60), 60);
    }

    /// The resume give-up point: ahead while expiry + grace is in the future, none once it has passed.
    #[test]
    fn the_resume_deadline_is_expiry_plus_grace() {
        let g = Duration::from_secs(600);
        assert!(deadline_at(1_000_000, 1_000_000, g).is_some());
        assert!(deadline_at(1_000_000, 1_599_999, g).is_some());
        assert!(deadline_at(1_000_000, 1_600_000, g).is_none());
        assert!(deadline_at(1_000_000, u64::MAX, g).is_none());
    }
}
