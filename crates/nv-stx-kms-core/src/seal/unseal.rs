//! Unseal (SEAM-22 §3.14) as a library step, shared by `nv-stx-kms serve` and the `kms-feasibility` tool (WP-D3-14):
//! k officer shares and the unseal manifest give the member's SEK generations ([`unseal_sek`]), and with them the
//! state store opens ([`open_store`]).
//!
//! [`open_store`] runs, in order: the store's pre-unseal guard (Meta authenticated by a pinned AuSK key, format and
//! release floor; [`Store::verify_sealed`]), the manifest's AuSK signature against the same pinned keys, the share
//! combination (each candidate ARR checked against `arr_commitment`), the SEK escrows and the canary escrow (each
//! unwrapped under ARR and checked against its commitment), the sealed AuSK ([`Store::unseal_ausk`]), then
//! [`Store::open`] and [`Store::verify_records`]. The caller checks the manifest's release floor against its own
//! artifact before calling. An absent or empty store is [`StoreError::Uninitialized`] (`KMS_STATE_CORRUPT`): nothing
//! here creates one.
//!
//! Memory: ARR lives in a locked arena slot from the moment it is combined and is dropped before this returns. The
//! SEK generations are held in zeroizing heap buffers ([`SekKeys`]): [`SekSource`] hands out borrowed keys, which a
//! locked slot (exposed only inside a closure) cannot back.

use core::fmt;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;

use nv_stx_kms_proto::lease_types::AuthorityStamp;
use zeroize::Zeroizing;

use crate::hierarchy::{ArrCommitContext, KEY_LEN, kwp_ctx_v1_unwrap, verify_commitment};
use crate::seal::manifest::{
    EscrowRecord, ManifestSigError, PinnedKey, SecretKind, UnsealManifest,
};
use crate::seal::shamir::{self, SECRET_LEN, ShamirError, Share};
use crate::secret_memory::{ArenaError, SecretArena};
use crate::state::ausk::AUSK_SLOT_LEN;
use crate::state::store::{OpenOptions, SekSource, Store, StoreError};

/// Bytes of the arenas this module creates (one page holds ARR's slot, or the AuSK's).
const ARENA_BYTES: usize = 4096;

/// The SEK generations of an unsealed member: the current (highest) one and the older ones it still holds.
pub struct SekKeys {
    current: (u32, Zeroizing<[u8; KEY_LEN]>),
    older: Vec<(u32, Zeroizing<[u8; KEY_LEN]>)>,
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

impl SekKeys {
    /// One generation (genesis: the SEK it has just escrowed).
    pub fn single(generation: NonZeroU32, key: Zeroizing<[u8; KEY_LEN]>) -> SekKeys {
        SekKeys {
            current: (generation.get(), key),
            older: Vec::new(),
        }
    }
}

impl SekSource for SekKeys {
    fn current(&self) -> (u32, &[u8; KEY_LEN]) {
        (self.current.0, &self.current.1)
    }

    fn by_generation(&self, generation: u32) -> Option<&[u8; KEY_LEN]> {
        if generation == self.current.0 {
            return Some(&self.current.1);
        }
        self.older
            .iter()
            .find(|(g, _)| *g == generation)
            .map(|(_, k)| &**k)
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
            UnsealError::Arena(e) => write!(f, "secret arena: {e}"),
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

/// Reconstructs ARR from `shares` (checked against the manifest's `arr_commitment`) into a locked slot, unwraps every
/// SEK escrow and the canary escrow under it (each checked against its commitment), drops ARR, and returns the SEK
/// generations. The manifest's signature is the caller's to have checked.
///
/// # Errors
/// [`UnsealError::Shares`], [`UnsealError::Escrow`] or [`UnsealError::Arena`].
pub fn unseal_sek(m: &UnsealManifest, shares: &[Share]) -> Result<UnsealedSek, UnsealError> {
    let arr_ctx = ArrCommitContext {
        authority_id: m.authority_id,
        authority_epoch: m.epoch,
        recovery_generation: m.recovery_generation,
    };
    let check = |cand: &[u8; SECRET_LEN]| verify_commitment(cand, &arr_ctx, &m.arr_commitment);
    // SEAM-22 INV-KMS-14: unseal needs k distinct officers' shares; fewer never reconstruct a verified ARR
    let combined =
        shamir::combine_verified(shares, m.threshold, check).map_err(UnsealError::Shares)?;
    // SEAM-22 INV-KMS-31: ARR moves into the locked arena at once; the zeroizing candidate is dropped
    let arena = SecretArena::new(ARENA_BYTES, SECRET_LEN).map_err(UnsealError::Arena)?;
    let mut arr_slot = arena.alloc().map_err(UnsealError::Arena)?;
    arr_slot
        .fill(|b| b.copy_from_slice(combined.secret.as_slice()))
        .ok_or(UnsealError::Arena(ArenaError::Exhausted))?;
    let rejected = combined.rejected.clone();
    drop(combined);
    // SEAM-22 INV-KMS-41: ARR opens only EscrowContext material, here the SEK and the canary
    let open = |rec: &EscrowRecord| -> Result<Zeroizing<[u8; KEY_LEN]>, UnsealError> {
        let ctx = rec
            .escrow_context(m.authority_id, m.epoch)
            .map_err(|_| UnsealError::Escrow)?;
        arr_slot
            .expose(|b| {
                let arr: &[u8; SECRET_LEN] = b.try_into().ok()?;
                let secret = kwp_ctx_v1_unwrap(arr, &ctx, &rec.wrapped).ok()?;
                if !verify_commitment(secret.as_slice(), &ctx, &rec.commitment) {
                    return None;
                }
                let bytes: &[u8; KEY_LEN] = secret.as_slice().try_into().ok()?;
                let mut k = Zeroizing::new([0u8; KEY_LEN]);
                *k = *bytes;
                Some(k)
            })
            .flatten()
            .ok_or(UnsealError::Escrow)
    };
    let mut generations: Vec<(u32, Zeroizing<[u8; KEY_LEN]>)> = Vec::new();
    for rec in &m.sek_escrows {
        let generation = match (rec.secret_kind, rec.secret_generation) {
            (SecretKind::Sek, Some(g)) => g.get(),
            _ => return Err(UnsealError::Escrow),
        };
        if generations.iter().any(|(g, _)| *g == generation) {
            return Err(UnsealError::Escrow);
        }
        generations.push((generation, open(rec)?));
    }
    // the canary proves the reconstructed ARR is the authority's, independently of the SEK escrows
    drop(open(&m.canary_escrow)?);
    drop(arr_slot);
    generations.sort_by_key(|(g, _)| *g);
    let current = generations.pop().ok_or(UnsealError::Escrow)?;
    Ok(UnsealedSek {
        sek: SekKeys {
            current,
            older: generations,
        },
        rejected,
    })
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
}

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
    let unsealed = unseal_sek(manifest, shares)?;
    let sek: Arc<dyn SekSource> = Arc::new(unsealed.sek);
    let arena = SecretArena::new(ARENA_BYTES, AUSK_SLOT_LEN).map_err(UnsealError::Arena)?;
    let signer =
        Store::unseal_ausk(dir, opts, pinned, sek.as_ref(), &arena).map_err(UnsealError::Store)?;
    let store =
        Store::open(dir, opts, pinned, sek, Arc::new(signer)).map_err(UnsealError::Store)?;
    // SEAM-22 INV-KMS-29: a value of an unknown struct or schema, or one that does not authenticate, refuses unseal
    store.verify_records().map_err(UnsealError::Store)?;
    Ok(UnsealedStore {
        store,
        applied,
        rejected: unsealed.rejected,
    })
}
