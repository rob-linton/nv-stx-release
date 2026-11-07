//! The card end of credential renewal over `nvcc/1` (S1.9 C2c; SEAM-23 §3.6.1; owner ruling RN-7, card half): the
//! install of a renewed credential, testable without h2. The scheduler and the REQUEST/RESPONSE exchange are the
//! channel task's ([`super::super::console_channel`]); this module is what that task calls with the console's 200.
//!
//! [`RenewStore::install`], in order:
//! 1. the binding is still the active one at the generation the card renewed (a renewal that raced a newer record is
//!    refused, never applied over it);
//! 2. the feed check of SEAM-23 §3.6.1 (0.6), SEAM-13 §3.16 rule 2's shape ([`renewal_feed_check`]): this card holds no
//!    revocation feed yet, so it proceeds;
//! 3. the response ([`check_renewed`]): its `credential_generation` is the old one + 1; the chain is `[leaf, CA]`; the
//!    delivered CA carries the stored key-9 CA's key (compared by SPKI, never by DER: the console re-issues its CA
//!    certificate per serve); the leaf passes `check_mgmt_credential` under the STORED CA as the one anchor, for this
//!    card's `MK`, this console, this node and this binding generation, at the card's clock (not expired); and
//!    `credential_not_after` is the leaf's `notAfter`; and the delivered `[leaf, CA]` yields the leaf's own validity
//!    window (`mgmt_credential_validity` is `Some`, #1187 MED-1);
//! 4. one `0x8021` update of the same binding (keys 7, 9 and 10 changed, every other key kept), durable before it is
//!    used.
//!
//! Any refusal journals nothing and drops the received chain. The caller logs one warn with [`RenewRefusal::cause`];
//! the install logs one info (binding, old → new generation). Never a key, a nonce, a signature or a certificate.

use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nv_stx_console_proto::binding::{
    self, BINDING_RECORD_TYPE, BindingState, ConsoleBinding, Established, PAYLOAD_VERSION,
};
use nv_stx_console_proto::envelope::RenewResponse;
use nv_stx_errors::ErrorCode;
use nv_stx_identity::cert::{CertificateDer, check_mgmt_credential, mgmt_credential_validity};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_types::id::{ConsoleBindingId, NodeId};

use super::{channel_target, fold, next_seq};
use crate::bootstrap_store::Journal;
use crate::identity_floors::Keys;
use crate::mgmt::console_channel::ChannelTarget;

/// Why a renewed credential was not installed (each one journals nothing).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RenewRefusal {
    /// The feed check refused (SEAM-23 §3.6.1 (0.6): `ID_FLOOR_ROLLBACK` or `ID_REVOCATION_FEED_STALE`).
    Feed(ErrorCode),
    /// The binding is no longer the active one at the renewed generation.
    Stale,
    /// The response's `credential_generation` is not the old one + 1.
    Generation,
    /// The delivered CA does not carry the stored key-9 CA's key.
    CaKey,
    /// `check_mgmt_credential` refused the leaf under the stored CA (its code: another `MK`, another SAN, a leaf the
    /// stored CA did not sign, an expired leaf, a chain that is not `[leaf, CA]`).
    Credential(&'static str),
    /// `credential_not_after` is not the leaf's `notAfter`, or not in the future.
    NotAfter,
    /// The delivered `[leaf, CA]` has no readable validity window (`mgmt_credential_validity` is `None`).
    Validity,
    /// The key store, the journal or the encoder failed: nothing is known to be journalled.
    Unavailable,
}

impl RenewRefusal {
    /// The cause the warn names.
    pub(crate) fn cause(self) -> &'static str {
        match self {
            RenewRefusal::Feed(c) => c.name().unwrap_or("feed"),
            RenewRefusal::Stale => "binding_not_current",
            RenewRefusal::Generation => "credential_generation",
            RenewRefusal::CaKey => "ca_key",
            RenewRefusal::Credential(code) => code,
            RenewRefusal::NotAfter => "credential_not_after",
            RenewRefusal::Validity => "validity_window",
            RenewRefusal::Unavailable => "unavailable",
        }
    }
}

/// What the card holds of the SEAM-13 revocation feed. This card has no feed yet (the feed slice adds the held set and
/// its age), so the only state is [`FeedState::NoFeed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FeedState {
    /// No revocation feed at all.
    NoFeed,
}

/// SEAM-23 §3.6.1 (0.6) "Renewal reads the feed": SEAM-13 §3.16 rule 2's check on the active binding before a renewed
/// credential is journalled. A binding a held `ConsoleBinding` entry covers is `ID_FLOOR_ROLLBACK`, a revoked set that
/// is missing or older than `identity.feed.max_staleness_s` is `ID_REVOCATION_FEED_STALE`, and a card with no feed at
/// all proceeds. Only the last case exists on this card today.
///
/// # Errors
/// The refusal code (none today).
pub(crate) fn renewal_feed_check(
    feed: FeedState,
    _binding: &ConsoleBinding,
) -> Result<(), ErrorCode> {
    match feed {
        // the third case of the seam's §3.6.1 (0.6): a card with no feed at all proceeds
        FeedState::NoFeed => Ok(()),
    }
}

/// RN-7's checks of a 200's renew body against the active binding `b` (established `e`) at the card's clock `now_s`, in
/// the module doc's order (step 3). Pure: no journal, no key store.
///
/// # Errors
/// [`RenewRefusal`]; the first failing check wins.
pub(crate) fn check_renewed(
    b: &ConsoleBinding,
    e: &Established,
    mk_spki: &[u8],
    node: &NodeId,
    r: &RenewResponse,
    now_s: u64,
) -> Result<NonZeroU64, RenewRefusal> {
    // RN-7: exactly the next generation (a skipped or repeated one is refused)
    let next = e
        .credential_generation
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .filter(|n| *n == r.credential_generation)
        .ok_or(RenewRefusal::Generation)?;
    let invalid = RenewRefusal::Credential("ID_CERT_CHAIN_INVALID");
    let ([leaf, delivered_ca], [_, stored_ca]) =
        (r.credential_chain.as_slice(), e.credential_chain.as_slice())
    else {
        return Err(invalid);
    };
    // SEAM-23 INV-CON-48: the device-management CA is identified by its key, never by DER, issuer or serial
    let stored_key = leaf_spki(stored_ca).ok_or(RenewRefusal::CaKey)?;
    if leaf_spki(delivered_ca).as_deref() != Some(stored_key.as_slice()) {
        return Err(RenewRefusal::CaKey);
    }
    // SEAM-13 INV-ID-15: key-bound to this card's MK, for this console, node and binding generation, under the STORED
    // CA as the only anchor, not expired at the card's clock
    let chain = [
        CertificateDer::from(leaf.as_slice()),
        CertificateDer::from(stored_ca.as_slice()),
    ];
    let facts = check_mgmt_credential(
        &chain,
        mk_spki,
        &b.console_identity,
        node,
        b.binding_generation,
        now_s,
    )
    .map_err(|c| RenewRefusal::Credential(c.code()))?;
    if facts.not_after != r.credential_not_after || facts.not_after <= now_s {
        return Err(RenewRefusal::NotAfter);
    }
    // #1187 MED-1: the chain as delivered must yield the leaf's own validity window, which the RN-7 schedule reads
    // after the install (a delivered CA with the stored key but another subject has none: refused, never installed)
    let delivered = [
        CertificateDer::from(leaf.as_slice()),
        CertificateDer::from(delivered_ca.as_slice()),
    ];
    if mgmt_credential_validity(&delivered).is_none() {
        return Err(RenewRefusal::Validity);
    }
    Ok(next)
}

/// What the channel task needs from the host for renewal: the journal (to re-read the binding and journal the update),
/// the key store (`MK`'s SPKI) and the card's wall clock. It holds no reference to the [`super::ConsoleHost`].
pub(crate) struct RenewStore {
    journal: Arc<Mutex<dyn Journal>>,
    keys: Keys,
    origin: Instant,
    wall_origin_ms: u64,
}

impl RenewStore {
    /// A store over `journal` and `keys` whose wall clock reads `wall_origin_ms` at `origin`.
    pub(crate) fn new(
        journal: Arc<Mutex<dyn Journal>>,
        keys: Keys,
        origin: Instant,
        wall_origin_ms: u64,
    ) -> Self {
        Self {
            journal,
            keys,
            origin,
            wall_origin_ms,
        }
    }

    /// The host journal (C3: [`super::delegation::update_delegation`] journals under its lock).
    pub(crate) fn journal(&self) -> &Arc<Mutex<dyn Journal>> {
        &self.journal
    }

    /// The card's wall clock, Unix milliseconds (no trusted time, SEAM-06; OQ-14).
    pub(crate) fn now_unix_ms(&self) -> u64 {
        let elapsed = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.wall_origin_ms.saturating_add(elapsed)
    }

    /// The channel target of `binding_id`'s latest `0x8021`, re-read from the journal, when it is still active with its
    /// channel enabled (`None` otherwise, or when the journal cannot be read).
    pub(crate) fn current(&self, binding_id: ConsoleBindingId) -> Option<ChannelTarget> {
        let journal = self.journal.lock().ok()?;
        let f = fold(journal.frames()).ok()?;
        let node = journal.node_id().and_then(|n| NodeId::from_bytes(n).ok())?;
        let b = f
            .binding(binding_id)
            .filter(|b| b.state == BindingState::Active && b.channel_enabled)?;
        channel_target(b, node, next_seq(journal.frames()).saturating_sub(1))
    }

    /// Installs the renewal `r` of `binding_id` from credential generation `old` (module doc): the new generation once
    /// its one `0x8021` update is durable.
    ///
    /// # Errors
    /// [`RenewRefusal`]; nothing is journalled on any refusal.
    pub(crate) fn install(
        &self,
        binding_id: ConsoleBindingId,
        old: NonZeroU64,
        r: &RenewResponse,
    ) -> Result<NonZeroU64, RenewRefusal> {
        let mk_spki = self
            .keys
            .public_key_spki(MK_KEY_NAME)
            .map_err(|_| RenewRefusal::Unavailable)?;
        let now_s = self.now_unix_ms() / 1000;
        let mut journal = self.journal.lock().map_err(|_| RenewRefusal::Unavailable)?;
        let folded = fold(journal.frames()).map_err(|_| RenewRefusal::Unavailable)?;
        let node = journal
            .node_id()
            .and_then(|n| NodeId::from_bytes(n).ok())
            .ok_or(RenewRefusal::Unavailable)?;
        let b = folded
            .binding(binding_id)
            .filter(|b| b.state == BindingState::Active)
            .ok_or(RenewRefusal::Stale)?;
        let e = b
            .established
            .as_ref()
            .filter(|e| e.credential_generation == old.get())
            .ok_or(RenewRefusal::Stale)?;
        renewal_feed_check(FeedState::NoFeed, b).map_err(RenewRefusal::Feed)?;
        let next = check_renewed(b, e, &mk_spki, &node, r, now_s)?;
        // RN-7 step 3: the same binding, keys 7, 9 and 10 changed, every other key kept
        let updated = ConsoleBinding {
            established: Some(Established {
                credential_generation: next.get(),
                credential_chain: r.credential_chain.clone(),
                credential_not_after: r.credential_not_after,
                ..e.clone()
            }),
            ..b.clone()
        };
        let bytes = binding::encode_binding(&updated).map_err(|_| RenewRefusal::Unavailable)?;
        // SEAM-19 INV-DEP-09: the new credential is durable before the channel uses it
        journal
            .append_batch(&[(BINDING_RECORD_TYPE, PAYLOAD_VERSION, bytes)])
            .map_err(|_| RenewRefusal::Unavailable)?;
        tracing::info!(
            binding_id = %binding_id.to_text(),
            binding_generation = b.binding_generation,
            credential_generation_old = old.get(),
            credential_generation_new = next.get(),
            "nvcc/1 credential renewal installed"
        );
        Ok(next)
    }
}
