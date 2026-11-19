//! The member-local officer ceremony (SEAM-22 §3.14 U2), the KMS role's end: shares arrive one per
//! `SubmitUnsealShare` over the supervisor socket ([`crate::supervisor`]), are held in locked arena memory, and when k
//! distinct valid ones are held the same unseal path as the `--share-fd` start runs
//! ([`crate::serve::open_authority_keep`]: the manifest, `Store::verify_sealed`, `combine_verified` into ARR's locked slot,
//! the SEK escrows, the sealed AuSK, `Store::open`, `verify_records`). Only after it all succeeds is the opened
//! authority published into [`crate::serve::Service::authority`] (a `OnceLock`): that single store is the switch from
//! SEALED to UNSEALED, so a `kms.local` session sees either no authority (refused) or a fully opened one, never a
//! half-open state.
//!
//! **Shares** (SEAM-22 INV-KMS-13, INV-KMS-31): each accepted share (`x ‖ y`, [`SHARE_LEN`] bytes) is copied into its
//! own slot of a locked, non-dumpable arena created at sealed start (no arena, no sealed start: exit 78). A share is
//! checked before it is held: its length, `x` in range, `x` one of the manifest's officers, and no share with that `x`
//! already held; a refused share is never held and the count does not advance. At k, each slot is decoded into a
//! kms-core `Share` (a zeroizing input, as the `--share-fd` path reads it) for the combine and dropped right after.
//! Every held share is zeroized (its slot dropped) on unseal, on a refused set (a commitment mismatch or any other
//! unseal refusal), on `AbortCeremony`, when the ceremony window (30 min from the first held share, SEAM-22 §3.14)
//! passes, and on process exit. No share, ARR or SEK byte is written to disk, logged, traced or put in an error
//! string: logs name share counts, public `x` values and refusal kinds only.
//!
//! **Lock order**: the ceremony mutex, then the authority's `OnceLock` (set only under the mutex). A poisoned ceremony
//! mutex zeroizes every held share on each later call, so the member stays sealed (fail closed).

use std::path::PathBuf;
use std::sync::{MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_kms_core::seal::shamir::{SHARE_LEN, Share};
use nv_stx_kms_core::secret_memory::{SecretArena, SecretSlot};
use nv_stx_kms_proto::admin::{AdminRequest, SealState, UnsealProgress, UnsealRefusal};
use nv_stx_kms_proto::lease_types::Separation;

use nv_stx_kms_core::seal::unseal::HeldArr;

use crate::serve::{OpenRefusal, Service, open_authority_keep};
use crate::session::Authority;

/// The ceremony window: held shares expire this long after the first one was accepted (SEAM-22 §3.14, 30 min).
pub(crate) const CEREMONY_WINDOW: Duration = Duration::from_secs(30 * 60);
/// Bytes of the share arena: one page holds every share of the largest set (16 × 33 bytes).
const SHARE_ARENA_BYTES: usize = 4096;

/// What unseal needs besides the shares: the state, the operator's pinned AuSK public key and separation, and the
/// manifest's officer set (read and signature-checked at sealed start).
pub(crate) struct Unsealer {
    pub(crate) state_dir: PathBuf,
    pub(crate) ausk_public: Vec<u8>,
    pub(crate) separation: Separation,
    /// The `share_x` of every officer in the manifest.
    pub(crate) officers: Vec<u8>,
    /// Policy `peer_unseal` (SEAM-22 OD-KMS-05 (a)): true keeps ARR after unseal ([`crate::serve::open_authority_keep`])
    /// so this member can answer a U1 `UNSEAL_REQUEST`; false drops it, as before.
    pub(crate) peer_unseal: bool,
}

/// The ceremony state (behind `Service::ceremony`).
pub(crate) struct Ceremony {
    /// The manifest's threshold k.
    k: u8,
    /// `None` when the member was unsealed at start (`--share-fd`): there is nothing to collect.
    unsealer: Option<Unsealer>,
    /// The locked share arena (sealed start only).
    arena: Option<SecretArena>,
    /// The held shares: public `x` and the share in its locked slot.
    held: Vec<(u8, SecretSlot)>,
    /// When the first held share was accepted.
    started: Option<Instant>,
    /// The window after which held shares expire ([`CEREMONY_WINDOW`]; a test shortens it).
    pub(crate) window: Duration,
}

impl std::fmt::Debug for Ceremony {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-22 INV-KMS-13: never a share byte; the threshold, the public x values held and the window only
        let held_x: Vec<u8> = self.held.iter().map(|(x, _)| *x).collect();
        f.debug_struct("Ceremony")
            .field("k", &self.k)
            .field("sealed", &self.unsealer.is_some())
            .field("held_x", &held_x)
            .field("window_started", &self.started.is_some())
            .field("window", &self.window)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds the officer shares in their locked slots (S5)
impl nv_stx_telemetry::scope::NeverEmit for Ceremony {}

impl Ceremony {
    /// A sealed member's ceremony: the share arena is created and locked now.
    ///
    /// # Errors
    /// The arena cannot be created or locked (SEAM-22 INV-KMS-31: no share is ever held in pageable memory).
    pub(crate) fn sealed(k: u8, unsealer: Unsealer) -> Result<Ceremony, String> {
        // SEAM-22 INV-KMS-31: shares are held only in locked, non-dumpable memory; no arena, no sealed start
        let arena = SecretArena::new(SHARE_ARENA_BYTES, SHARE_LEN)
            .map_err(|e| format!("the share arena cannot be locked: {e}"))?;
        Ok(Ceremony {
            k,
            unsealer: Some(unsealer),
            arena: Some(arena),
            held: Vec::new(),
            started: None,
            window: CEREMONY_WINDOW,
        })
    }

    /// The ceremony of a member unsealed at start: nothing to collect.
    pub(crate) fn unsealed(k: u8) -> Ceremony {
        Ceremony {
            k,
            unsealer: None,
            arena: None,
            held: Vec::new(),
            started: None,
            window: CEREMONY_WINDOW,
        }
    }

    fn received(&self) -> u8 {
        u8::try_from(self.held.len()).unwrap_or(u8::MAX)
    }

    /// Zeroizes every held share (each slot is wiped when it drops) and restarts the window.
    fn clear(&mut self) {
        // SEAM-22 INV-KMS-13: zeroized on completion, refusal, abort and expiry
        self.held.clear();
        self.started = None;
    }

    /// Drops the held shares when the window has passed; true when it did.
    fn expire(&mut self, now: Instant) -> bool {
        match self.started {
            Some(t) if now.saturating_duration_since(t) >= self.window => {
                let n = self.held.len();
                self.clear();
                tracing::info!(held = n, "unseal ceremony expired: held shares zeroized");
                true
            }
            _ => false,
        }
    }
}

fn lock(svc: &Service) -> MutexGuard<'_, Ceremony> {
    svc.ceremony.lock().unwrap_or_else(|p: PoisonError<_>| {
        let mut c = p.into_inner();
        // fail closed: a poisoned ceremony never accumulates shares
        c.clear();
        tracing::error!("the ceremony lock is poisoned: held shares zeroized");
        c
    })
}

/// The member's seal state.
pub(crate) fn seal_state(svc: &Service) -> SealState {
    if svc.authority.get().is_some() {
        SealState::Unsealed
    } else {
        SealState::Sealed
    }
}

/// Expires held shares whose window passed (the expiry thread calls it; every request does too).
pub(crate) fn expire(svc: &Service) {
    lock(svc).expire(Instant::now());
}

/// Zeroizes every held share (the stop path calls it before the process exits).
pub(crate) fn zeroize_held(svc: &Service) {
    lock(svc).clear();
}

/// Answers one supervisor-channel request (module docs). The answer never carries a share byte.
pub(crate) fn handle(svc: &Service, req: AdminRequest) -> UnsealProgress {
    let op = req.op();
    let mut c = lock(svc);
    c.expire(Instant::now());
    let refusal = match req {
        AdminRequest::Status => UnsealRefusal::None,
        AdminRequest::AbortCeremony => {
            let n = c.held.len();
            c.clear();
            tracing::info!(held = n, "unseal ceremony aborted: held shares zeroized");
            UnsealRefusal::None
        }
        AdminRequest::SubmitUnsealShare(s) => submit(svc, &mut c, s.share.as_slice()),
    };
    let state = seal_state(svc);
    let received = if state == SealState::Unsealed {
        0
    } else {
        c.received()
    };
    UnsealProgress::new(op, received, c.k, state, refusal)
}

/// One share (module docs "Shares").
fn submit(svc: &Service, c: &mut Ceremony, share: &[u8]) -> UnsealRefusal {
    if svc.authority.get().is_some() {
        return UnsealRefusal::AlreadyUnsealed;
    }
    let Some(unsealer) = c.unsealer.as_ref() else {
        return UnsealRefusal::AlreadyUnsealed;
    };
    // x ‖ y with x in 1..=16; nothing of y is looked at here
    let x = match share {
        [x, ..] if share.len() == SHARE_LEN && (1..=16).contains(x) => *x,
        _ => {
            tracing::warn!(len = share.len(), "unseal share refused: malformed");
            return UnsealRefusal::MalformedShare;
        }
    };
    if !unsealer.officers.contains(&x) {
        tracing::warn!(share_x = x, "unseal share refused: no officer holds this x");
        return UnsealRefusal::NotAnOfficer;
    }
    if c.held.iter().any(|(h, _)| *h == x) {
        tracing::warn!(
            share_x = x,
            "unseal share refused: already submitted in this ceremony"
        );
        return UnsealRefusal::AlreadySubmitted;
    }
    let Some(arena) = c.arena.as_ref() else {
        return UnsealRefusal::UnsealFailed;
    };
    // SEAM-22 INV-KMS-31: the held copy lives only in a locked arena slot
    let mut slot = match arena.alloc() {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "unseal share refused: no locked slot");
            return UnsealRefusal::UnsealFailed;
        }
    };
    if slot.fill(|b| b.copy_from_slice(share)).is_none() {
        return UnsealRefusal::UnsealFailed;
    }
    c.held.push((x, slot));
    if c.started.is_none() {
        c.started = Some(Instant::now());
    }
    tracing::info!(
        share_x = x,
        received = c.held.len(),
        k = c.k,
        "unseal share held"
    );
    if c.held.len() < usize::from(c.k) {
        return UnsealRefusal::None;
    }
    unseal(svc, c)
}

/// k distinct shares are held: the `--share-fd` start's unseal path, then the switch, then the held shares zeroized
/// whatever the outcome.
fn unseal(svc: &Service, c: &mut Ceremony) -> UnsealRefusal {
    let shares: Result<Vec<Share>, ()> = c
        .held
        .iter()
        .map(|(_, slot)| slot.expose(|b| Share::decode(b).ok()).flatten().ok_or(()))
        .collect();
    let outcome = match (shares, c.unsealer.as_ref()) {
        (Ok(shares), Some(u)) => open_authority_keep(
            &u.state_dir,
            &u.ausk_public,
            &shares,
            u.separation,
            u.peer_unseal,
        )
        .map_err(Some),
        _ => Err(None),
    };
    // SEAM-22 INV-KMS-13: the held shares are zeroized on completion and on refusal alike
    c.clear();
    match outcome {
        Ok((authority, held)) => {
            if !publish(svc, c, authority, held) {
                return UnsealRefusal::AlreadyUnsealed;
            }
            tracing::info!(
                k = c.k,
                "unsealed by the officer ceremony: key operations are served"
            );
            UnsealRefusal::None
        }
        Err(Some(OpenRefusal::Shares(why))) => {
            tracing::warn!(reason = %why, "unseal refused: the shares do not reconstruct the committed ARR; held shares zeroized, still sealed");
            UnsealRefusal::CommitmentMismatch
        }
        Err(Some(OpenRefusal::Other(why))) => {
            tracing::error!(reason = %why, "unseal refused; held shares zeroized, still sealed");
            UnsealRefusal::UnsealFailed
        }
        Err(None) => {
            tracing::error!("unseal refused: a held share could not be read back; still sealed");
            UnsealRefusal::UnsealFailed
        }
    }
}

/// The switch to unsealed (module docs), under the ceremony lock the caller holds: ARR first when the policy kept it
/// (so a peer session that sees the authority also sees it), then the authority, one store each; the ceremony's
/// officer inputs are dropped and `STATUS=` says unsealed. False when the authority was already published (then
/// `authority` and `held` drop here, zeroized).
fn publish(svc: &Service, c: &mut Ceremony, authority: Authority, held: Option<HeldArr>) -> bool {
    if svc.authority.get().is_some() {
        tracing::error!("unseal: the authority was already published");
        return false;
    }
    if let Some(h) = held {
        // SEAM-22 OD-KMS-05: held only under peer_unseal = true (the open kept it only then)
        if svc.held_arr.set(h).is_err() {
            tracing::error!("unseal: ARR was already held");
            return false;
        }
    }
    // the switch: one store into the OnceLock, after the store opened and verified (nothing half-open)
    if svc.authority.set(authority).is_err() {
        tracing::error!("unseal: the authority was already published");
        return false;
    }
    c.unsealer = None;
    c.arena = None;
    if let Err(e) = svc.notifier.status(UNSEALED_STATUS) {
        tracing::warn!(error = %e, "STATUS cannot be sent");
    }
    true
}

/// U1 peer unseal, the receiving side's switch (SEAM-22 §3.14 U1; [`crate::peer`]): under the ceremony lock, while
/// still sealed, `open` opens the store with an admitted giver's transfer, then the same switch as the officer ceremony
/// ([`publish`]); any officer share held so far is zeroized. Nothing is opened when the member is already unsealed.
///
/// # Errors
/// The member is already unsealed, or `open` refused (it stays sealed; the officer ceremony is still possible).
pub(crate) fn unseal_from_peer(
    svc: &Service,
    open: impl FnOnce() -> Result<(Authority, Option<HeldArr>), String>,
) -> Result<(), String> {
    let mut c = lock(svc);
    if svc.authority.get().is_some() {
        return Err("already unsealed".to_owned());
    }
    let (authority, held) = open()?;
    // SEAM-22 INV-KMS-13: officer shares are no longer needed once unsealed
    c.clear();
    if publish(svc, &mut c, authority, held) {
        Ok(())
    } else {
        Err("the authority was already published".to_owned())
    }
}

/// The `STATUS=` line after the ceremony unsealed the member.
pub(crate) const UNSEALED_STATUS: &str = "unsealed: kms.local serves key operations";
