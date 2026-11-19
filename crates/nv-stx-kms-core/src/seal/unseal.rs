//! Unseal (SEAM-22 §3.14) as a library step, shared by `nv-stx-kms serve` and the `kms-feasibility` tool (WP-D3-14):
//! k officer shares and the unseal manifest give the member's SEK generations ([`unseal_sek`]), and with them the
//! state store opens ([`open_store`]).
//!
//! [`open_store`] runs, in order: the store's pre-unseal guard (Meta authenticated by a pinned AuSK key, format and
//! release floor; [`Store::verify_sealed`]), the manifest's AuSK signature against the same pinned keys, the share
//! combination (each candidate ARR checked against `arr_commitment`), the SEK escrows and the canary escrow (each
//! unwrapped under ARR and checked against its commitment), the namespace roots (each NSK opened under ARR, then its
//! NRK under the NSK, into [`NamespaceRoots`]; ARR is dropped right after), the sealed AuSK ([`Store::unseal_ausk`]), then
//! [`Store::open`] and [`Store::verify_records`]. The caller checks the manifest's release floor against its own
//! artifact before calling. An absent or empty store is [`StoreError::Uninitialized`] (`KMS_STATE_CORRUPT`): nothing
//! here creates one.
//!
//! U1 peer unseal ([`open_store_from_peer`], [`super::peer_unseal`]) runs the same steps with ARR and the SEKs an
//! admitted peer sent instead of shares. Under policy `peer_unseal = true` ([`open_store_keep_arr`], and
//! `open_store_from_peer` with `keep_arr`) the member keeps ARR as [`HeldArr`] instead of dropping it.
//!
//! Memory (SEAM-22 INV-KMS-31): ARR lives in a locked arena slot from the moment it is combined and, under
//! `peer_unseal = false`, is dropped before the AuSK's arena exists, so before this returns: the slot is locked before the shares are combined, [`shamir::combine_verified`] accumulates the
//! Lagrange sum inside it and checks each candidate against `arr_commitment` where it lies, and no ARR value is
//! returned or moved (scan: `arr_is_reconstructed_only_in_its_locked_slot`). Outside the slot stay the officer shares
//! (inputs, zeroized on drop) and one share's per-byte Lagrange products, in registers. Each SEK generation lives, for its whole life in the process, in a slot of one locked, non-dumpable
//! arena of its own ([`SekKeys`]): genesis draws it there ([`SekKeys::generate`]), unseal unwraps the escrow straight
//! into it, and [`SekSource`] lends it only to closures. No arena, no SEK: when the arena cannot be created or locked
//! (`RLIMIT_MEMLOCK`, `ENOMEM`, a target without the arena) unseal and genesis refuse; nothing falls back to pageable
//! memory. The aws-lc operations a lent SEK feeds keep transient copies of their own (SEAM-15 OD-KEY-23): HKDF's
//! extract copies its input key into a zeroizing heap box for the length of one derivation, and HMAC copies its key
//! into a stack block it cleanses before returning.

use core::fmt;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::rand::SecureRandom;
use nv_stx_kms_proto::lease_types::AuthorityStamp;

use crate::hierarchy::{ArrCommitContext, KEY_LEN, kwp_ctx_v1_unwrap_into, verify_commitment};
use crate::seal::manifest::{
    EscrowRecord, ManifestSigError, PinnedKey, SecretKind, UnsealManifest,
};
use crate::seal::shamir::{self, SECRET_LEN, ShamirError, Share};
use crate::secret_memory::{ArenaError, SecretArena, SecretSlot};
use crate::state::ausk::AUSK_SLOT_LEN;
use crate::state::store::{NamespaceRoots, OpenOptions, SekSource, Store, StoreError};

#[cfg(test)]
mod tests;

/// Bytes of the arenas this module creates (one page holds ARR's slot, or the AuSK's).
const ARENA_BYTES: usize = 4096;

/// The SEK generations of an unsealed member: the current (highest) one and the older ones it still holds, each in
/// a slot of one locked, non-dumpable arena (SEAM-22 INV-KMS-31; the slots keep the mapping alive). Every slot is
/// zeroized when `SekKeys` drops, and the mapping with the last of them.
pub struct SekKeys {
    current: (u32, SecretSlot),
    older: Vec<(u32, SecretSlot)>,
}

impl fmt::Debug for SekKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-22 INV-KMS-30: no key byte is ever printed
        f.debug_struct("SekKeys")
            .field("current_generation", &self.current.0)
            .field("older", &self.older.len())
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: the SEK slots are S5; no telemetry field path, Debug shows generations only
impl nv_stx_telemetry::scope::NeverEmit for SekKeys {}

/// Why [`SekKeys::generate`] failed. Carries no secret byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SekKeysError {
    /// No locked, non-dumpable arena slot (the SEK is never held anywhere else).
    Arena(ArenaError),
    /// The random generator failed.
    Random,
}

impl fmt::Display for SekKeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SekKeysError::Arena(e) => write!(f, "SEK: {e}"),
            SekKeysError::Random => f.write_str("SEK: system random failed"),
        }
    }
}

impl std::error::Error for SekKeysError {}

impl SekKeys {
    /// The arena for `generations` SEK slots (at least one; the mapping is a whole number of pages).
    fn arena_for(generations: usize) -> Result<SecretArena, ArenaError> {
        SecretArena::new(generations.max(1).saturating_mul(KEY_LEN), KEY_LEN)
    }

    /// Genesis: one fresh SEK of `generation`, drawn by `rng` straight into a locked slot. Escrow it with
    /// [`with_current_sek`](crate::state::store::with_current_sek).
    ///
    /// # Errors
    /// [`SekKeysError::Arena`] when the arena cannot be created or locked (no SEK exists then);
    /// [`SekKeysError::Random`].
    pub fn generate(
        generation: NonZeroU32,
        rng: &dyn SecureRandom,
    ) -> Result<SekKeys, SekKeysError> {
        // SEAM-22 INV-KMS-31: locked or refused, never a pageable fallback
        let arena = SekKeys::arena_for(1).map_err(SekKeysError::Arena)?;
        let mut slot = arena.alloc().map_err(SekKeysError::Arena)?;
        slot.fill(|b| rng.fill(b))
            .ok_or(SekKeysError::Arena(ArenaError::Exhausted))?
            .map_err(|_| SekKeysError::Random)?;
        Ok(SekKeys {
            current: (generation.get(), slot),
            older: Vec::new(),
        })
    }

    /// The SEK generations held, ascending (public numbers; peer unseal sends each one, SEAM-22 §3.13).
    pub(crate) fn generations(&self) -> Vec<u32> {
        let mut g: Vec<u32> = self.older.iter().map(|(g, _)| *g).collect();
        g.push(self.current.0);
        g.sort_unstable();
        g
    }

    /// Test hook: a handle to the arena holding the SEK slots (keeps it mapped after `SekKeys` drops).
    #[cfg(test)]
    pub(crate) fn arena(&self) -> SecretArena {
        self.current.1.arena()
    }

    /// Test hook: the arena indices of the SEK slots.
    #[cfg(test)]
    pub(crate) fn slot_indices(&self) -> Vec<usize> {
        core::iter::once(&self.current)
            .chain(&self.older)
            .map(|(_, s)| s.index())
            .collect()
    }
}

/// Lends the key in `slot` to `f`; `false` when the slot is not exactly one key long (then `f` does not run).
fn lend(slot: &SecretSlot, f: impl FnOnce(&[u8; KEY_LEN])) -> bool {
    slot.expose(|b| <&[u8; KEY_LEN]>::try_from(b).map(f).is_ok())
        .unwrap_or(false)
}

impl SekSource for SekKeys {
    fn with_current(&self, f: &mut dyn FnMut(u32, &[u8; KEY_LEN])) -> bool {
        let generation = self.current.0;
        lend(&self.current.1, |k| f(generation, k))
    }

    fn with_generation(&self, generation: u32, f: &mut dyn FnMut(&[u8; KEY_LEN])) -> bool {
        let slot = if generation == self.current.0 {
            Some(&self.current.1)
        } else {
            self.older
                .iter()
                .find(|(g, _)| *g == generation)
                .map(|(_, s)| s)
        };
        slot.is_some_and(|s| lend(s, f))
    }
}

/// Why unseal failed. Carries no secret byte; share attributions are public x values.
#[derive(Debug)]
#[non_exhaustive]
pub enum UnsealError {
    /// The store refused (its [`StoreError::code`] is the SEAM-22 §6 code).
    Store(StoreError),
    /// The manifest's AuSK signature does not verify against the pinned keys.
    Manifest(ManifestSigError),
    /// The manifest names another authority than the store options.
    AuthorityMismatch,
    /// The shares do not reconstruct an ARR that matches `arr_commitment` (fewer than k, duplicates, corrupt).
    Shares(ShamirError),
    /// An escrow does not open under the reconstructed ARR, or is not a well-formed SEK escrow.
    Escrow,
    /// No locked arena slot.
    Arena(ArenaError),
    /// Peer unseal (U1): the transfer's `recovery_generation` is not this member's manifest's.
    PeerGeneration,
    /// Peer unseal (U1): the transferred ARR does not match this member's manifest's `arr_commitment`.
    PeerArr,
    /// Peer unseal (U1): the transferred SEK generations are not exactly the ones this member's escrows open to.
    PeerSek,
}

impl UnsealError {
    /// The SEAM-22 §6 code, where one applies.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            UnsealError::Store(e) => e.code(),
            _ => None,
        }
    }
}

impl fmt::Display for UnsealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnsealError::Store(e) => write!(f, "{} ({e})", e.code().unwrap_or("no SEAM-22 code")),
            UnsealError::Manifest(e) => write!(f, "manifest signature refused: {e}"),
            UnsealError::AuthorityMismatch => {
                f.write_str("the manifest belongs to another authority than the store")
            }
            UnsealError::Shares(e) => write!(f, "shares refused: {e:?}"),
            UnsealError::Escrow => {
                f.write_str("an escrow does not open under the reconstructed ARR")
            }
            UnsealError::Arena(e) => write!(f, "{e}"),
            UnsealError::PeerGeneration => {
                f.write_str("peer unseal: the transfer is for another recovery generation")
            }
            UnsealError::PeerArr => {
                f.write_str("peer unseal: the transferred ARR does not match arr_commitment")
            }
            UnsealError::PeerSek => {
                f.write_str("peer unseal: the transferred SEKs differ from the escrowed ones")
            }
        }
    }
}

impl std::error::Error for UnsealError {}

/// What [`unseal_sek`] gives.
#[derive(Debug)]
pub struct UnsealedSek {
    /// The SEK generations of the manifest's escrows.
    pub sek: SekKeys,
    /// x values of submitted shares that took part in no passing subset (attributed as wrong).
    pub rejected: Vec<u8>,
}

// SEAM-18 INV-TEL-07: holds the SEK slots (S5); the derived Debug shows `SekKeys`'s redacted form and public x values
impl nv_stx_telemetry::scope::NeverEmit for UnsealedSek {}

/// Reconstructs ARR from `shares` (checked against the manifest's `arr_commitment`) into a locked slot, unwraps every
/// SEK escrow straight into a slot of the SEK arena and the canary escrow into a slot beside ARR (each checked against
/// its commitment), drops ARR and the canary, and returns the SEK generations. The manifest's signature is the
/// caller's to have checked.
///
/// # Errors
/// [`UnsealError::Shares`], [`UnsealError::Escrow`] or [`UnsealError::Arena`] (the ARR or the SEK arena cannot be
/// created or locked: unseal refuses and no SEK byte was unwrapped).
pub fn unseal_sek(m: &UnsealManifest, shares: &[Share]) -> Result<UnsealedSek, UnsealError> {
    unseal_sek_keep_arr(m, shares).map(|(unsealed, _arr)| unsealed)
}

/// [`unseal_sek`], also returning ARR's locked slot and its arena, for [`open_store`] to open the namespace roots
/// with before it drops them (INV-KMS-31: the slot never leaves this module).
fn unseal_sek_keep_arr(
    m: &UnsealManifest,
    shares: &[Share],
) -> Result<(UnsealedSek, (SecretSlot, SecretArena)), UnsealError> {
    let arr_ctx = arr_context(m);
    let check = |cand: &[u8; SECRET_LEN]| verify_commitment(cand, &arr_ctx, &m.arr_commitment);
    // SEAM-22 INV-KMS-31: ARR's slot is locked before any ARR byte exists; refused, unseal reconstructs nothing
    let arena = SecretArena::new(ARENA_BYTES, SECRET_LEN).map_err(UnsealError::Arena)?;
    let mut arr_slot = arena.alloc().map_err(UnsealError::Arena)?;
    // SEAM-22 INV-KMS-14: unseal needs k distinct officers' shares; fewer never reconstruct a verified ARR
    // SEAM-22 INV-KMS-31: ARR is reconstructed and checked inside the locked slot, never in a stack value
    let rejected = shamir::combine_verified(shares, m.threshold, &mut arr_slot, check)
        .map_err(UnsealError::Shares)?;
    #[cfg(test)]
    arr_slot.expose(|b| shamir::combine_probe::fire("unseal_sek", "combined", b));
    let sek = open_escrows(m, &arr_slot, &arena)?;
    Ok((UnsealedSek { sek, rejected }, (arr_slot, arena)))
}

/// The context `m`'s `arr_commitment` binds ARR to.
fn arr_context(m: &UnsealManifest) -> ArrCommitContext {
    ArrCommitContext {
        authority_id: m.authority_id,
        authority_epoch: m.epoch,
        recovery_generation: m.recovery_generation,
    }
}

/// Opens every SEK escrow of `m` under the ARR in `arr_slot`, each straight into a slot of a new SEK arena, and the
/// canary escrow into a slot of `arena` (each checked against its commitment; the canary dropped), and returns the SEK
/// generations. ARR's own check against `arr_commitment` is the caller's.
fn open_escrows(
    m: &UnsealManifest,
    arr_slot: &SecretSlot,
    arena: &SecretArena,
) -> Result<SekKeys, UnsealError> {
    // SEAM-22 INV-KMS-31: the SEK arena is locked before any SEK byte exists here; refused, unseal holds no SEK
    let sek_arena = SekKeys::arena_for(m.sek_escrows.len()).map_err(UnsealError::Arena)?;
    // SEAM-22 INV-KMS-41: ARR opens only EscrowContext material, here the SEK and the canary
    let open_into = |rec: &EscrowRecord, slot: &mut SecretSlot| -> Result<(), UnsealError> {
        let ctx = rec
            .escrow_context(m.authority_id, m.epoch)
            .map_err(|_| UnsealError::Escrow)?;
        arr_slot
            .expose(|b| {
                let arr: &[u8; SECRET_LEN] = b.try_into().ok()?;
                // SEAM-22 INV-KMS-31: unwrapped straight into the locked slot, no intermediate copy; a refused
                // unwrap's partial bytes are wiped with the slot
                let n = slot
                    .fill(|out| kwp_ctx_v1_unwrap_into(arr, &ctx, &rec.wrapped, out).ok())
                    .flatten()?;
                slot.expose(|s| {
                    n == KEY_LEN
                        && s.get(..n)
                            .is_some_and(|k| verify_commitment(k, &ctx, &rec.commitment))
                })
                .filter(|ok| *ok)
            })
            .flatten()
            .map(|_| ())
            .ok_or(UnsealError::Escrow)
    };
    let mut generations: Vec<(u32, SecretSlot)> = Vec::new();
    for rec in &m.sek_escrows {
        let generation = match (rec.secret_kind, rec.secret_generation) {
            (SecretKind::Sek, Some(g)) => g.get(),
            _ => return Err(UnsealError::Escrow),
        };
        if generations.iter().any(|(g, _)| *g == generation) {
            return Err(UnsealError::Escrow);
        }
        let mut slot = sek_arena.alloc().map_err(UnsealError::Arena)?;
        open_into(rec, &mut slot)?;
        generations.push((generation, slot));
    }
    // the canary proves the reconstructed ARR is the authority's, independently of the SEK escrows
    let mut canary = arena.alloc().map_err(UnsealError::Arena)?;
    open_into(&m.canary_escrow, &mut canary)?;
    drop(canary);
    generations.sort_by_key(|(g, _)| *g);
    let current = generations.pop().ok_or(UnsealError::Escrow)?;
    Ok(SekKeys {
        current,
        older: generations,
    })
}

/// ARR as an unsealed member keeps it while policy `peer_unseal` is true (SEAM-22 OD-KMS-05 (a); U1 peer unseal,
/// §3.13-§3.14; XO ruling of 18 November 2026, which limits the 10 November drop ruling to `peer_unseal = false`): its
/// own locked, non-dumpable arena slot, lent only to closures in this crate, zeroized when this drops (the member
/// drops it on seal and at exit). It is used only for escrow unwraps and for `UNSEAL_TRANSFER` to an admitted,
/// committed member (INV-KMS-31, INV-KMS-41).
pub struct HeldArr {
    slot: SecretSlot,
    recovery_generation: u64,
    /// The member's SEK generations (the store's own source, shared, never copied): what a transfer sends with ARR.
    sek: Arc<SekKeys>,
}

impl fmt::Debug for HeldArr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-22 INV-KMS-30: no key byte is ever printed
        f.debug_struct("HeldArr")
            .field("recovery_generation", &self.recovery_generation)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds ARR (S5); Debug shows only the public generation
impl nv_stx_telemetry::scope::NeverEmit for HeldArr {}

impl HeldArr {
    /// The `RecoveryGeneration` of the manifest ARR was checked against.
    pub fn recovery_generation(&self) -> u64 {
        self.recovery_generation
    }

    /// The member's SEK generations, sent with ARR.
    pub(crate) fn sek(&self) -> &SekKeys {
        &self.sek
    }

    /// Lends ARR to `f`; `false` when the slot is not exactly one ARR long (then `f` does not run).
    pub(crate) fn lend(&self, f: impl FnOnce(&[u8; SECRET_LEN])) -> bool {
        self.slot
            .expose(|b| <&[u8; SECRET_LEN]>::try_from(b).map(f).is_ok())
            .unwrap_or(false)
    }

    /// Test hook: the arena holding ARR's slot and the slot's index.
    #[cfg(test)]
    pub(crate) fn arena_slot(&self) -> (SecretArena, usize) {
        (self.slot.arena(), self.slot.index())
    }
}

/// ARR and SEK generations received in an `UNSEAL_TRANSFER` from an admitted peer, each in a slot of one locked arena
/// ([`super::peer_unseal::receive_transfer`] decodes them straight there).
pub struct PeerArr {
    pub(crate) arr: SecretSlot,
    /// The arena of `arr` and the SEK slots.
    pub(crate) arena: SecretArena,
    pub(crate) recovery_generation: u64,
    pub(crate) seks: Vec<(u32, SecretSlot)>,
}

impl fmt::Debug for PeerArr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-22 INV-KMS-30: no key byte is ever printed
        f.debug_struct("PeerArr")
            .field("recovery_generation", &self.recovery_generation)
            .field(
                "sek_generations",
                &self.seks.iter().map(|(g, _)| *g).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds ARR and SEKs (S5); Debug shows only public generations
impl nv_stx_telemetry::scope::NeverEmit for PeerArr {}

/// Whether two equal-length secrets are equal, reading every byte whatever differs.
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Where ARR comes from for [`open_store_arr`].
enum ArrIn<'a> {
    /// k officers' shares (U2).
    Shares(&'a [Share]),
    /// An admitted peer's transfer (U1).
    Peer(PeerArr),
}

/// An unsealed, opened state store.
#[derive(Debug)]
pub struct UnsealedStore {
    /// The store, its writes signed by the unsealed AuSK.
    pub store: Store,
    /// The last applied entry stamp (Meta `applied`, AuSK-authenticated): every later entry is above it.
    pub applied: AuthorityStamp,
    /// x values of submitted shares that took part in no passing subset.
    pub rejected: Vec<u8>,
    /// Every namespace's NRK, opened under ARR during unseal (`local-software` custody; empty when no domain has
    /// roots).
    pub roots: NamespaceRoots,
}

// SEAM-18 INV-TEL-07: holds the store (its SEK source and AuSK signer, S5) and the NRK slots; the derived Debug shows
// `Store`'s and `NamespaceRoots`' redacted forms, the public stamp and public x values
impl nv_stx_telemetry::scope::NeverEmit for UnsealedStore {}

/// Opens the state store in `dir` after unseal (module docs for the order). `pinned` holds the operator's trust
/// anchor for the AuSK; `manifest` is the decoded unseal manifest, whose release floor the caller has checked.
///
/// # Errors
/// [`UnsealError::Store`] with [`StoreError::Uninitialized`] for an absent or empty store, or a store with no applied
/// entry (none was ever written by a genesis); the other store refusals as [`Store::open`]; the manifest, share,
/// escrow and arena refusals.
pub fn open_store(
    dir: &Path,
    opts: &OpenOptions,
    pinned: &[PinnedKey<'_>],
    manifest: &UnsealManifest,
    shares: &[Share],
) -> Result<UnsealedStore, UnsealError> {
    open_store_keys(dir, opts, pinned, manifest, shares).map(|(opened, _keys)| opened)
}

/// [`open_store`] under policy `peer_unseal = true` (SEAM-22 OD-KMS-05 (a)): the same steps, and ARR is kept in its
/// locked slot as [`HeldArr`] instead of dropped, so this member can serve U1 peer unseal ([`HeldArr`]'s rules).
///
/// # Errors
/// As [`open_store`].
pub fn open_store_keep_arr(
    dir: &Path,
    opts: &OpenOptions,
    pinned: &[PinnedKey<'_>],
    manifest: &UnsealManifest,
    shares: &[Share],
) -> Result<(UnsealedStore, HeldArr), UnsealError> {
    let (opened, _keys, held) =
        open_store_arr(dir, opts, pinned, manifest, ArrIn::Shares(shares), true)?;
    held.map(|h| (opened, h)).ok_or(UnsealError::Escrow)
}

/// U1 peer unseal, the receiving side (SEAM-22 §3.13-§3.14): opens the state store in `dir` with the ARR and SEKs an
/// admitted peer sent ([`super::peer_unseal::receive_transfer`]) instead of officer shares. The transfer must be for
/// this member's manifest's recovery generation; its ARR must match the manifest's `arr_commitment` and open the
/// canary; and its SEK generations must be exactly the ones this member's own escrows open to, byte for byte. Then the
/// store opens as at [`open_store`]. `keep_arr` is policy `peer_unseal`: true keeps ARR as [`HeldArr`].
///
/// # Errors
/// [`UnsealError::PeerGeneration`], [`UnsealError::PeerArr`], [`UnsealError::PeerSek`], or [`open_store`]'s refusals
/// other than the share ones.
pub fn open_store_from_peer(
    dir: &Path,
    opts: &OpenOptions,
    pinned: &[PinnedKey<'_>],
    manifest: &UnsealManifest,
    transfer: PeerArr,
    keep_arr: bool,
) -> Result<(UnsealedStore, Option<HeldArr>), UnsealError> {
    open_store_arr(dir, opts, pinned, manifest, ArrIn::Peer(transfer), keep_arr)
        .map(|(opened, _keys, held)| (opened, held))
}

/// [`open_store`], also returning the store's SEK source (the crate's memory tests read its arena).
fn open_store_keys(
    dir: &Path,
    opts: &OpenOptions,
    pinned: &[PinnedKey<'_>],
    manifest: &UnsealManifest,
    shares: &[Share],
) -> Result<(UnsealedStore, Arc<SekKeys>), UnsealError> {
    open_store_arr(dir, opts, pinned, manifest, ArrIn::Shares(shares), false)
        .map(|(opened, keys, _held)| (opened, keys))
}

/// ARR from `arr` checked and in its locked slot (with its arena), with the SEK generations it opens and the shares it
/// rejected.
fn arr_and_sek(
    manifest: &UnsealManifest,
    arr: ArrIn<'_>,
) -> Result<(SecretSlot, SecretArena, SekKeys, Vec<u8>), UnsealError> {
    match arr {
        ArrIn::Shares(shares) => {
            let (unsealed, (slot, arena)) = unseal_sek_keep_arr(manifest, shares)?;
            Ok((slot, arena, unsealed.sek, unsealed.rejected))
        }
        ArrIn::Peer(t) => {
            if t.recovery_generation != manifest.recovery_generation {
                return Err(UnsealError::PeerGeneration);
            }
            let ctx = arr_context(manifest);
            // SEAM-22 INV-KMS-14: a peer's ARR is used only if it is the authority's (its commitment), as officers'
            // shares are
            let ok = t
                .arr
                .expose(|b| {
                    <&[u8; SECRET_LEN]>::try_from(b)
                        .is_ok_and(|a| verify_commitment(a, &ctx, &manifest.arr_commitment))
                })
                .unwrap_or(false);
            if !ok {
                return Err(UnsealError::PeerArr);
            }
            // the canary and every SEK escrow open under it here (a canary that does not open is Escrow)
            let canary_arena =
                SecretArena::new(ARENA_BYTES, SECRET_LEN).map_err(UnsealError::Arena)?;
            let sek = open_escrows(manifest, &t.arr, &canary_arena)?;
            // SEAM-22 INV-KMS-10: the SEKs sent must be exactly the ones this member's own escrows hold
            let want = sek.generations();
            let mut got: Vec<u32> = t.seks.iter().map(|(g, _)| *g).collect();
            got.sort_unstable();
            if got != want {
                return Err(UnsealError::PeerSek);
            }
            for (g, slot) in &t.seks {
                let mut same = false;
                let lent = sek.with_generation(*g, &mut |mine| {
                    same = slot
                        .expose(|theirs| same_secret(theirs, mine))
                        .unwrap_or(false);
                });
                if !(lent && same) {
                    return Err(UnsealError::PeerSek);
                }
            }
            Ok((t.arr, t.arena, sek, Vec::new()))
        }
    }
}

/// The open steps shared by U2 (officer shares) and U1 (a peer's transfer); `keep_arr` returns ARR as [`HeldArr`].
fn open_store_arr(
    dir: &Path,
    opts: &OpenOptions,
    pinned: &[PinnedKey<'_>],
    manifest: &UnsealManifest,
    arr_in: ArrIn<'_>,
    keep_arr: bool,
) -> Result<(UnsealedStore, Arc<SekKeys>, Option<HeldArr>), UnsealError> {
    // SEAM-22 INV-KMS-29: Meta is authenticated by a pinned AuSK key and the floor checked before any unseal step
    let meta = Store::verify_sealed(dir, opts, pinned).map_err(|e| match e {
        // SEAM-22 INV-KMS-06: an absent or emptied store is refused as Store::open refuses it, never re-created
        StoreError::NotFound("store") => UnsealError::Store(StoreError::Uninitialized),
        e => UnsealError::Store(e),
    })?;
    let applied = meta
        .applied
        .ok_or(UnsealError::Store(StoreError::Uninitialized))?;
    // SEAM-22 INV-KMS-29: a manifest whose signature does not verify against the pinned AuSK is never used
    manifest
        .verify_signatures(pinned)
        .map_err(UnsealError::Manifest)?;
    if manifest.authority_id.0 != *opts.authority_id.as_bytes() {
        return Err(UnsealError::AuthorityMismatch);
    }
    let (arr, arr_arena, sek_keys, rejected) = arr_and_sek(manifest, arr_in)?;
    let keys = Arc::new(sek_keys);
    let sek: Arc<dyn SekSource> = keys.clone();
    // SEAM-22 INV-KMS-36: the NRKs open only through ARR → NSK, here, while ARR is alive; a root that does not open
    // refuses unseal (fail closed)
    let roots = Store::open_namespace_roots(
        dir,
        &opts.authority_id,
        sek.as_ref(),
        (&arr, &arr_arena),
        manifest.epoch,
        manifest.recovery_generation,
    )
    .map_err(UnsealError::Store)?;
    drop(arr_arena);
    // SEAM-22 INV-KMS-31: under policy `peer_unseal = false` ARR is dropped before the AuSK's arena exists and before
    // open_store returns (XO ruling of 10 November 2026). Under `peer_unseal = true` (OD-KMS-05 (a), the default; XO
    // ruling of 18 November 2026) the member keeps ARR in this locked, non-dumpable slot as HeldArr, lent only to
    // closures and zeroized on seal or exit, for escrow unwraps and UNSEAL_TRANSFER to an admitted, committed member
    // only (INV-KMS-41)
    let held = if keep_arr {
        Some(HeldArr {
            slot: arr,
            recovery_generation: manifest.recovery_generation,
            sek: keys.clone(),
        })
    } else {
        drop(arr);
        None
    };
    let arena = SecretArena::new(ARENA_BYTES, AUSK_SLOT_LEN).map_err(UnsealError::Arena)?;
    let signer =
        Store::unseal_ausk(dir, opts, pinned, sek.as_ref(), &arena).map_err(UnsealError::Store)?;
    let store =
        Store::open(dir, opts, pinned, sek, Arc::new(signer)).map_err(UnsealError::Store)?;
    // SEAM-22 INV-KMS-29: a value of an unknown struct or schema, or one that does not authenticate, refuses unseal
    store.verify_records().map_err(UnsealError::Store)?;
    Ok((
        UnsealedStore {
            store,
            applied,
            rejected,
            roots,
        },
        keys,
        held,
    ))
}
