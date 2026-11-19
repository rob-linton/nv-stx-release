//! U1 peer unseal over `nvkms-peer/1` (SEAM-22 §3.13-§3.14; WP-D4-07 S5.7 slice 4): the `UNSEAL_REQUEST` and
//! `UNSEAL_TRANSFER` bodies, an unsealed member's decision to answer, and the receiving decode.
//!
//! The order of a session is [`crate::consensus::peer::PeerSession`]'s: no unseal frame before peer admission
//! (INV-KMS-09), none to or from an approved pending join, and an `UNSEAL_TRANSFER` only as the answer to this
//! session's own `UNSEAL_REQUEST`, once (INV-KMS-10). On top of that gate:
//! - the unsealed member answers ([`answer_request`]) only on a session that proves its peer was admitted as a
//!   committed member and asked ([`PeerSession::unseal_requester`]; the answer takes the session, never a member ID),
//!   only while policy `peer_unseal` is true (SEAM-22 OD-KMS-05 (a), the default), only when it holds ARR
//!   ([`HeldArr`], kept only under that policy), only to a request that names that admitted peer itself, and only
//!   for its own recovery generation;
//! - the transfer body is built in a locked, non-dumpable arena slot ([`TransferBody`]) and decoded on the other side
//!   straight into locked slots ([`receive_transfer`], which wipes the bytes it read), and must echo the request's
//!   nonce;
//! - the receiver opens its store with it through [`crate::seal::unseal::open_store_from_peer`], which checks the ARR
//!   against its own manifest's `arr_commitment` and canary and each SEK against its own escrows.
//!
//! Bodies, big-endian, as the hello and consensus bodies of `nvkms-peer/1` [PROPOSED reading of §3.13's fields;
//! `peer.proto` arrives with the service wiring]:
//! - `UNSEAL_REQUEST`: `member_id`(16) ‖ `recovery_generation_known` u64 ‖ `sek_generation_known` u32 ‖ `nonce`(32);
//! - `UNSEAL_TRANSFER` (`SECRET_BODY`): `arr`(32) ‖ `recovery_generation` u64 ‖ `count` u16 (1..=
//!   [`MAX_TRANSFER_SEKS`]) ‖ `count` × (`generation` u32 ‖ `sek`(32)) ‖ `nonce`(32), the request's nonce echoed.
//!
//! Engine-harness runs of this exchange are unit evidence only, never quorum or HA evidence (INV-KMS-25).

use core::fmt;

use nv_stx_types::id::KmsMemberId;

use crate::consensus::peer::PeerSession;
use crate::hierarchy::KEY_LEN;
use crate::seal::shamir::SECRET_LEN;
use crate::seal::unseal::{HeldArr, PeerArr};
use crate::secret_memory::{ArenaError, SecretArena, SecretSlot};
use crate::state::store::SekSource;

/// The request nonce, echoed by the transfer.
pub const NONCE_LEN: usize = 32;
/// The `UNSEAL_REQUEST` body length.
pub const UNSEAL_REQUEST_LEN: usize = 16 + 8 + 4 + NONCE_LEN;
/// The most SEK generations one transfer carries.
pub const MAX_TRANSFER_SEKS: usize = 64;
const SEK_ENTRY_LEN: usize = 4 + KEY_LEN;
const TRANSFER_FIXED: usize = SECRET_LEN + 8 + 2 + NONCE_LEN;
/// The largest `UNSEAL_TRANSFER` body.
pub const UNSEAL_TRANSFER_MAX: usize = TRANSFER_FIXED + MAX_TRANSFER_SEKS * SEK_ENTRY_LEN;

/// The `UNSEAL_REQUEST` a sealed member sends (§3.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsealRequest {
    /// The sealed member asking: the admitted peer itself.
    pub member_id: KmsMemberId,
    /// The `RecoveryGeneration` of the sealed member's unseal manifest.
    pub recovery_generation_known: u64,
    /// The highest SEK generation the sealed member's manifest escrows.
    pub sek_generation_known: u32,
    /// Fresh per request; the transfer must echo it.
    pub nonce: [u8; NONCE_LEN],
}

impl UnsealRequest {
    /// The body bytes.
    pub fn encode(&self) -> [u8; UNSEAL_REQUEST_LEN] {
        let mut b = [0u8; UNSEAL_REQUEST_LEN];
        let (id, rest) = b.split_at_mut(16);
        id.copy_from_slice(self.member_id.as_bytes());
        let (rg, rest) = rest.split_at_mut(8);
        rg.copy_from_slice(&self.recovery_generation_known.to_be_bytes());
        let (sg, nonce) = rest.split_at_mut(4);
        sg.copy_from_slice(&self.sek_generation_known.to_be_bytes());
        nonce.copy_from_slice(&self.nonce);
        b
    }

    /// Decodes [`UnsealRequest::encode`]'s bytes.
    ///
    /// # Errors
    /// [`PeerUnsealError::Malformed`] for a body of another length or an invalid member ID.
    pub fn decode(b: &[u8]) -> Result<UnsealRequest, PeerUnsealError> {
        let b: &[u8; UNSEAL_REQUEST_LEN] = b
            .try_into()
            .map_err(|_| PeerUnsealError::Malformed("request length"))?;
        let (id, rest) = b.split_at(16);
        let (rg, rest) = rest.split_at(8);
        let (sg, nonce) = rest.split_at(4);
        let bad = |_| PeerUnsealError::Malformed("request");
        Ok(UnsealRequest {
            member_id: KmsMemberId::from_bytes(id.try_into().map_err(bad)?)
                .map_err(|_| PeerUnsealError::Malformed("member_id"))?,
            recovery_generation_known: u64::from_be_bytes(rg.try_into().map_err(bad)?),
            sek_generation_known: u32::from_be_bytes(sg.try_into().map_err(bad)?),
            nonce: nonce.try_into().map_err(bad)?,
        })
    }
}

/// Policy `peer_unseal` (SEAM-22 OD-KMS-05): (a) allowed for admitted members in committed membership by default;
/// `false` for stricter sites, where every unseal needs officers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerUnsealPolicy {
    /// Whether this member keeps ARR after unseal and answers `UNSEAL_REQUEST`.
    pub peer_unseal: bool,
}

impl Default for PeerUnsealPolicy {
    fn default() -> PeerUnsealPolicy {
        // SEAM-22 OD-KMS-05: interim (a), peer unseal on
        PeerUnsealPolicy { peer_unseal: true }
    }
}

/// Why an unsealed member does not answer an `UNSEAL_REQUEST` (it sends `SESSION_ERROR` and closes; nothing secret
/// was built).
#[derive(Debug)]
#[non_exhaustive]
pub enum UnsealRefused {
    /// The session is not an admitted, committed member's with an `UNSEAL_REQUEST` received and unanswered.
    NotAdmitted,
    /// Policy `peer_unseal` is false.
    PolicyOff,
    /// This member holds no ARR (sealed, or unsealed under `peer_unseal = false`).
    NoArr,
    /// The request names another member than the admitted peer of this session.
    OtherMember,
    /// The request is for another recovery generation than this member's.
    RecoveryGeneration,
    /// More SEK generations than one transfer carries.
    TooManySeks,
    /// No locked arena slot for the body, or a key could not be lent into it.
    Arena(ArenaError),
}

impl fmt::Display for UnsealRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnsealRefused::NotAdmitted => f.write_str(
                "peer unseal: no admitted, committed member's request outstanding on the session",
            ),
            UnsealRefused::PolicyOff => f.write_str("peer unseal: policy peer_unseal is false"),
            UnsealRefused::NoArr => f.write_str("peer unseal: this member holds no ARR"),
            UnsealRefused::OtherMember => {
                f.write_str("peer unseal: the request names another member than the peer")
            }
            UnsealRefused::RecoveryGeneration => {
                f.write_str("peer unseal: the request is for another recovery generation")
            }
            UnsealRefused::TooManySeks => f.write_str("peer unseal: too many SEK generations"),
            UnsealRefused::Arena(e) => write!(f, "peer unseal: {e}"),
        }
    }
}

impl std::error::Error for UnsealRefused {}

/// Why a received body was refused (the session closes).
#[derive(Debug)]
#[non_exhaustive]
pub enum PeerUnsealError {
    /// The body does not decode.
    Malformed(&'static str),
    /// The transfer does not echo this session's request nonce.
    NonceMismatch,
    /// No locked arena slot for the received keys.
    Arena(ArenaError),
}

impl fmt::Display for PeerUnsealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerUnsealError::Malformed(w) => write!(f, "peer unseal: malformed body ({w})"),
            PeerUnsealError::NonceMismatch => {
                f.write_str("peer unseal: the transfer does not echo the request nonce")
            }
            PeerUnsealError::Arena(e) => write!(f, "peer unseal: {e}"),
        }
    }
}

impl std::error::Error for PeerUnsealError {}

/// An encoded `UNSEAL_TRANSFER` body in a locked, non-dumpable arena slot, zeroized when this drops. The transport
/// reads it only through [`TransferBody::expose`].
pub struct TransferBody {
    slot: SecretSlot,
    len: usize,
}

impl fmt::Debug for TransferBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-22 INV-KMS-30: no key byte is ever printed
        f.debug_struct("TransferBody")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds ARR and SEKs (S5); Debug shows only the length
impl nv_stx_telemetry::scope::NeverEmit for TransferBody {}

impl TransferBody {
    /// The body length.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the body is empty (never, for a built body).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Lends the body bytes to `f`.
    pub fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        self.slot.expose(|b| b.get(..self.len).map(f)).flatten()
    }

    /// A zeroed, locked, non-dumpable body of `len` bytes for a received `UNSEAL_TRANSFER`, which the transport reads
    /// straight into with [`TransferBody::fill`] and hands to [`receive_transfer`]; `len` is the frame header's,
    /// already bounded by [`UNSEAL_TRANSFER_MAX`].
    ///
    /// # Errors
    /// [`PeerUnsealError::Malformed`] for a length of zero or over [`UNSEAL_TRANSFER_MAX`];
    /// [`PeerUnsealError::Arena`] when no locked slot can be had.
    pub fn locked(len: usize) -> Result<TransferBody, PeerUnsealError> {
        if len == 0 || len > UNSEAL_TRANSFER_MAX {
            return Err(PeerUnsealError::Malformed("transfer length"));
        }
        // SEAM-22 INV-KMS-31: the received ARR and SEKs land only in a locked, non-dumpable slot
        let arena = SecretArena::new(len, len).map_err(PeerUnsealError::Arena)?;
        let slot = arena.alloc().map_err(PeerUnsealError::Arena)?;
        Ok(TransferBody { slot, len })
    }

    /// Lends the body's `len` bytes to `f` for writing (the transport's read into locked memory).
    pub fn fill<R>(&mut self, f: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
        let len = self.len;
        self.slot.fill(|b| b.get_mut(..len).map(f)).flatten()
    }

    /// Test hook: the arena holding the body's slot and the slot's index.
    #[cfg(test)]
    pub(crate) fn arena_slot(&self) -> (SecretArena, usize) {
        (self.slot.arena(), self.slot.index())
    }
}

/// Appends into a fixed buffer; `false` once a write would not fit.
struct Writer<'a> {
    b: &'a mut [u8],
    at: usize,
}

impl Writer<'_> {
    fn put(&mut self, s: &[u8]) -> bool {
        let end = self.at.saturating_add(s.len());
        match self.b.get_mut(self.at..end) {
            Some(d) => {
                d.copy_from_slice(s);
                self.at = end;
                true
            }
            None => false,
        }
    }
}

/// The unsealed member's answer to `req`, received on `session` (§3.13 `UNSEAL_TRANSFER`): its ARR, its recovery
/// generation, every SEK generation it holds and the request's nonce, built in a locked slot. Whom it goes to comes
/// only from `session` ([`PeerSession::unseal_requester`]): a session whose peer passed admission as a committed
/// member and whose `UNSEAL_REQUEST` was received and is unanswered. The caller then sends the body only if
/// `PeerSession::send(UNSEAL_TRANSFER)` accepts it.
///
/// # Errors
/// [`UnsealRefused`]: the session is not an admitted, committed member's with a request outstanding, the policy is
/// off, no ARR is held, the request names another member or another recovery generation, or the body cannot be built
/// in locked memory.
pub fn answer_request(
    policy: PeerUnsealPolicy,
    session: &PeerSession,
    req: &UnsealRequest,
    held: Option<&HeldArr>,
) -> Result<TransferBody, UnsealRefused> {
    // SEAM-22 INV-KMS-10: ARR goes only to the member admission checked on this session (INV-KMS-09), a committed
    // member that asked on it; never to a peer ID the caller names
    let peer = session
        .unseal_requester()
        .ok_or(UnsealRefused::NotAdmitted)?;
    // SEAM-22 OD-KMS-05: a site with peer_unseal = false unseals only with officers
    if !policy.peer_unseal {
        return Err(UnsealRefused::PolicyOff);
    }
    let held = held.ok_or(UnsealRefused::NoArr)?;
    // SEAM-22 INV-KMS-10: the admitted peer may only ask for itself
    if req.member_id != peer {
        return Err(UnsealRefused::OtherMember);
    }
    if req.recovery_generation_known != held.recovery_generation() {
        return Err(UnsealRefused::RecoveryGeneration);
    }
    let sek = held.sek();
    let generations = sek.generations();
    let count = u16::try_from(generations.len())
        .ok()
        .filter(|&n| usize::from(n) <= MAX_TRANSFER_SEKS)
        .ok_or(UnsealRefused::TooManySeks)?;
    let len = TRANSFER_FIXED + usize::from(count) * SEK_ENTRY_LEN;
    // SEAM-22 INV-KMS-31: the body holding ARR and the SEKs is built only in a locked, non-dumpable slot
    let arena =
        SecretArena::new(UNSEAL_TRANSFER_MAX, UNSEAL_TRANSFER_MAX).map_err(UnsealRefused::Arena)?;
    let mut slot = arena.alloc().map_err(UnsealRefused::Arena)?;
    let built = slot
        .fill(|out| {
            let mut w = Writer { b: out, at: 0 };
            // SEAM-22 INV-KMS-41: ARR leaves this member only here, to an admitted, committed member
            let mut ok = false;
            let lent = held.lend(|arr| ok = w.put(arr));
            ok = ok && lent;
            ok = ok
                && w.put(&held.recovery_generation().to_be_bytes())
                && w.put(&count.to_be_bytes());
            for g in &generations {
                let mut put = false;
                ok = ok && w.put(&g.to_be_bytes());
                let lent = sek.with_generation(*g, &mut |k| put = w.put(k));
                ok = ok && lent && put;
            }
            ok && w.put(&req.nonce) && w.at == len
        })
        .unwrap_or(false);
    if !built {
        return Err(UnsealRefused::Arena(ArenaError::Exhausted));
    }
    Ok(TransferBody { slot, len })
}

/// Decodes a received `UNSEAL_TRANSFER` body, read into locked memory ([`TransferBody::locked`]), straight into
/// locked slots, and wipes `body` (its slot zeroizes on drop), whatever the outcome. The transfer must echo
/// `expected_nonce`, the nonce of this session's request. The keys are then checked by
/// [`crate::seal::unseal::open_store_from_peer`].
///
/// # Errors
/// [`PeerUnsealError::Malformed`] (length, count, duplicate generation), [`PeerUnsealError::NonceMismatch`] or
/// [`PeerUnsealError::Arena`].
pub fn receive_transfer(
    body: TransferBody,
    expected_nonce: &[u8; NONCE_LEN],
) -> Result<PeerArr, PeerUnsealError> {
    // SEAM-22 INV-KMS-31: the received bytes of ARR and the SEKs are never outside locked memory: the body is a locked
    // slot and the decode copies each key into its own locked slot
    let r = body
        .expose(|b| decode_transfer(b, expected_nonce))
        .unwrap_or(Err(PeerUnsealError::Malformed("transfer slot")));
    drop(body);
    r
}

fn decode_transfer(
    body: &[u8],
    expected_nonce: &[u8; NONCE_LEN],
) -> Result<PeerArr, PeerUnsealError> {
    let bad = PeerUnsealError::Malformed;
    if body.len() < TRANSFER_FIXED {
        return Err(bad("transfer length"));
    }
    let (arr, rest) = body.split_at(SECRET_LEN);
    let (rg, rest) = rest.split_at(8);
    let (count, rest) = rest.split_at(2);
    let count = usize::from(u16::from_be_bytes(
        count.try_into().map_err(|_| bad("count"))?,
    ));
    if count == 0 || count > MAX_TRANSFER_SEKS || rest.len() != count * SEK_ENTRY_LEN + NONCE_LEN {
        return Err(bad("transfer count"));
    }
    let (entries, nonce) = rest.split_at(count * SEK_ENTRY_LEN);
    if nonce != expected_nonce.as_slice() {
        return Err(PeerUnsealError::NonceMismatch);
    }
    // SEAM-22 INV-KMS-31: received keys go straight into locked slots
    let arena = SecretArena::new((count + 1) * KEY_LEN, KEY_LEN).map_err(PeerUnsealError::Arena)?;
    let copy_into = |src: &[u8]| -> Result<SecretSlot, PeerUnsealError> {
        let mut slot = arena.alloc().map_err(PeerUnsealError::Arena)?;
        slot.fill(|d| {
            d.get_mut(..src.len())
                .map(|d| d.copy_from_slice(src))
                .is_some()
        })
        .filter(|ok| *ok)
        .ok_or(PeerUnsealError::Malformed("key"))?;
        Ok(slot)
    };
    let arr = copy_into(arr)?;
    let mut seks: Vec<(u32, SecretSlot)> = Vec::with_capacity(count);
    for e in entries.chunks(SEK_ENTRY_LEN) {
        let (g, k) = e.split_at(4);
        let g = u32::from_be_bytes(g.try_into().map_err(|_| bad("generation"))?);
        if seks.iter().any(|(h, _)| *h == g) {
            return Err(bad("duplicate generation"));
        }
        seks.push((g, copy_into(k)?));
    }
    let recovery_generation = u64::from_be_bytes(rg.try_into().map_err(|_| bad("generation"))?);
    Ok(PeerArr {
        arr,
        arena,
        recovery_generation,
        seks,
    })
}
