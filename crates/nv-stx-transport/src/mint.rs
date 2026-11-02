//! The broker's sealed `TypedBuf` constructor (SEAM-09 §3.4, 0.7). Behind Cargo feature `mint`, which only
//! `nv-stx-kernel` may enable (`schemas/workspace/layers.toml` `[mint]` `"*/mint"`; SEAM-01 INV-WS-40). Pure: no I/O.
//!
//! Minting is the allocation. [`mint`] takes the slot's §3.5 state machine, requires it `Cleared` and applies
//! `Allocate` itself, so a cross-owner reuse has passed revoke, fence, drain, clear before it (INV-TR-05). The scope it
//! is given must carry the slot's next ownership generation (INV-TR-31), and `len` (the bytes already written for this
//! owner: 0 when fresh) must fit the slot. The result is only ever `Unverified`.
//!
//! A minted buffer cannot be typed `Verified`:
//!
//! ```compile_fail,E0308
//! use nv_stx_transport::class::{OwnerScope, Raw, TypedBuf, Verified};
//! use nv_stx_transport::state::Slot;
//! fn forge(slot: &mut Slot, scope: OwnerScope) -> TypedBuf<Raw, Verified> {
//!     nv_stx_transport::mint::mint::<Raw>(slot, 0, 4096, scope, 0).unwrap()
//! }
//! ```
//!
//! The paired positive: the same call typed `Unverified` compiles.
//!
//! ```
//! use nv_stx_transport::class::{OwnerScope, Raw, TypedBuf, Unverified};
//! use nv_stx_transport::mint::MintError;
//! use nv_stx_transport::state::Slot;
//! fn grant(slot: &mut Slot, scope: OwnerScope) -> Result<TypedBuf<Raw, Unverified>, MintError> {
//!     nv_stx_transport::mint::mint::<Raw>(slot, 0, 4096, scope, 0)
//! }
//! ```

use crate::class::{BufferClass, OwnerScope, SlotRef, TypedBuf, Unverified};
use crate::state::{Event, Refused, Slot, SlotState};

/// Why the broker could not mint. A refusal changes nothing: the slot keeps its state and generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintError {
    /// The slot is not `Cleared`: it is still owned, exposed, in flight, quarantined, or not yet zeroed.
    SlotNotCleared(SlotState),
    /// The scope's `owner_gen` is not the slot's next generation (stale, replayed or skipped).
    StaleOwnerGeneration { presented: u64, expected: u64 },
    /// `len` is larger than the slot.
    LenExceedsCapacity { len: u64, capacity: u64 },
    /// The slot's generation cannot increase any further; it is retired, never relabelled.
    GenerationExhausted,
}

/// Allocate `slot` (index `index`, `capacity` bytes) to `scope` and return its buffer, `len` bytes valid.
///
/// # Errors
/// [`MintError`]; nothing changes on a refusal.
pub fn mint<C: BufferClass>(
    slot: &mut Slot,
    index: u32,
    capacity: u64,
    scope: OwnerScope,
    len: u64,
) -> Result<TypedBuf<C, Unverified>, MintError> {
    // SEAM-09 INV-TR-05: only a cleared slot gets a new owner, so a reuse has gone through the clear first; and one
    // allocation yields one buffer, because the slot is no longer Cleared after this call.
    if slot.state() != SlotState::Cleared {
        return Err(MintError::SlotNotCleared(slot.state()));
    }
    // SEAM-09 INV-TR-31: the new owner's generation is exactly the next one; a stale or replayed scope is refused.
    let expected = slot
        .owner_gen()
        .checked_add(1)
        .ok_or(MintError::GenerationExhausted)?;
    let presented = scope.owner_gen.get();
    if presented != expected {
        return Err(MintError::StaleOwnerGeneration {
            presented,
            expected,
        });
    }
    // SEAM-09 INV-TR-01: the buffer never claims more bytes than its slot holds (§3.4 rule (d)).
    if len > capacity {
        return Err(MintError::LenExceedsCapacity { len, capacity });
    }
    slot.apply(Event::Allocate).map_err(|e| match e {
        Refused::GenerationExhausted => MintError::GenerationExhausted,
        Refused::NotAllowed { state, .. } => MintError::SlotNotCleared(state),
    })?;
    Ok(TypedBuf::unverified(
        SlotRef::new(index, scope.owner_gen),
        scope,
        len,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::class::Raw;
    use nv_stx_types::generation::Generation;
    use nv_stx_types::id::{NamespaceId, RequestId, TenantId};

    fn scope(ns: u8, owner_gen: u64) -> OwnerScope {
        OwnerScope {
            tenant: TenantId::from_bytes([1; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([ns; 16]).unwrap(),
            request: RequestId::from_bytes([3; 16]).unwrap(),
            execution_gen: Generation::FIRST,
            owner_gen: Generation::new(owner_gen).unwrap(),
        }
    }

    /// Drive an owned slot through to `Cleared` the only way §3.5 allows: release, then zeroed.
    fn clear(s: &mut Slot) {
        s.apply(Event::Release).unwrap();
        s.apply(Event::Zeroed).unwrap();
        assert!(s.is_reusable());
    }

    // Rule (c), INV-TR-31: the next generation mints; a stale one, and a replay of the first scope after a full clear,
    // are refused with the slot unchanged.
    #[test]
    fn ct_tr_54_only_the_next_owner_generation_mints() {
        let mut s = Slot::new();
        let e = mint::<Raw>(&mut s, 0, 4096, scope(2, 2), 0).err().unwrap();
        assert_eq!(
            e,
            MintError::StaleOwnerGeneration {
                presented: 2,
                expected: 1
            }
        );
        assert_eq!((s.state(), s.owner_gen()), (SlotState::Cleared, 0));
        let b = mint::<Raw>(&mut s, 0, 4096, scope(2, 1), 0).unwrap();
        assert_eq!(b.slot().owner_gen().get(), 1);
        assert_eq!((s.state(), s.owner_gen()), (SlotState::Owned, 1));
        clear(&mut s);
        // The replayed first scope is stale now.
        let e = mint::<Raw>(&mut s, 0, 4096, scope(2, 1), 0).err().unwrap();
        assert!(
            matches!(
                e,
                MintError::StaleOwnerGeneration {
                    presented: 1,
                    expected: 2
                }
            ),
            "{e:?}"
        );
        assert_eq!((s.state(), s.owner_gen()), (SlotState::Cleared, 1));
        // The paired positive: the fresh generation mints, for another namespace.
        let b = mint::<Raw>(&mut s, 0, 4096, scope(9, 2), 0).unwrap();
        assert_eq!(
            b.scope().namespace,
            NamespaceId::from_bytes([9; 16]).unwrap()
        );
        assert_eq!(b.slot().owner_gen().get(), 2);
    }

    // Rule (b), INV-TR-05: a slot that is not Cleared never gets a new owner; the same slot, once released and zeroed,
    // does. One allocation yields one buffer.
    #[test]
    fn ct_tr_54_only_a_cleared_slot_mints_and_only_once() {
        let mut s = Slot::new();
        let _first = mint::<Raw>(&mut s, 7, 4096, scope(2, 1), 0).unwrap();
        // A second mint for the same allocation, even with the next generation, is refused.
        let e = mint::<Raw>(&mut s, 7, 4096, scope(2, 2), 0).err().unwrap();
        assert_eq!(e, MintError::SlotNotCleared(SlotState::Owned));
        // Every non-Cleared state refuses, and the refusal changes nothing.
        let mut states = Vec::new();
        s.apply(Event::Expose).unwrap(); // Registered
        states.push(s);
        s.apply(Event::Submit).unwrap(); // InFlight
        states.push(s);
        let mut q = s;
        q.apply(Event::Timeout).unwrap(); // Quarantined
        states.push(q);
        let mut f = q;
        f.apply(Event::QualifiedFence).unwrap(); // Fenced
        states.push(f);
        s.apply(Event::AllCompletionsObserved).unwrap(); // Completed
        states.push(s);
        s.apply(Event::LastReferenceReleased).unwrap(); // Clearing
        states.push(s);
        for mut st in states {
            let before = st;
            // The state is checked first: with the next generation and with a stale one alike, a slot that is not
            // Cleared reports SlotNotCleared, never a generation error (the §3.5 machine would also refuse
            // Allocate; this ordering makes the explicit check observable).
            for g in [2, 5] {
                let e = mint::<Raw>(&mut st, 7, 4096, scope(2, g), 0).err().unwrap();
                assert_eq!(e, MintError::SlotNotCleared(before.state()));
                assert_eq!(st, before);
            }
        }
        // The paired positive: the same slot after Clearing -> Zeroed mints, under the next generation.
        s.apply(Event::Zeroed).unwrap();
        let b = mint::<Raw>(&mut s, 7, 4096, scope(5, 2), 0).unwrap();
        assert_eq!(b.slot().index(), 7);
    }

    // Rule (d): len == capacity mints; capacity + 1 is refused, with the slot unchanged.
    #[test]
    fn ct_tr_54_len_is_bounded_by_the_capacity() {
        let mut s = Slot::new();
        let e = mint::<Raw>(&mut s, 0, 4096, scope(2, 1), 4097)
            .err()
            .unwrap();
        assert_eq!(
            e,
            MintError::LenExceedsCapacity {
                len: 4097,
                capacity: 4096
            }
        );
        assert_eq!((s.state(), s.owner_gen()), (SlotState::Cleared, 0));
        let b = mint::<Raw>(&mut s, 0, 4096, scope(2, 1), 4096).unwrap();
        assert_eq!(b.len(), 4096);
        // The largest values do not overflow the check.
        let mut t = Slot::new();
        assert!(mint::<Raw>(&mut t, 0, u64::MAX, scope(2, 1), u64::MAX).is_ok());
    }

    // Rules (e) and (f): a view is exactly the bytes the owner wrote. A reused slot still holding the previous
    // namespace's bytes (the kernel's zeroing is checked in the kernel; here the memory is deliberately left dirty)
    // shows none of them through a fresh buffer, and only what the new owner wrote through a written one.
    #[test]
    fn ct_tr_54_a_view_is_bounded_by_len() {
        let mut mem = vec![0xA5u8; 4096]; // namespace A's bytes, left behind
        let mut s = Slot::new();
        let a = mint::<Raw>(&mut s, 0, 4096, scope(1, 1), 4096).unwrap();
        assert_eq!(a.view(&mem).unwrap().len(), 4096);
        clear(&mut s);
        // Namespace B, fresh: len 0, so nothing of A is visible.
        let fresh = mint::<Raw>(&mut s, 0, 4096, scope(2, 2), 0).unwrap();
        assert_eq!(fresh.view(&mem).unwrap(), &[] as &[u8]);
        // B writes 10 bytes; the broker's buffer for them shows exactly those 10, never A's tail.
        mem[..10].copy_from_slice(b"namespaceB");
        let mut t = Slot::new();
        let written = mint::<Raw>(&mut t, 0, 4096, scope(2, 1), 10).unwrap();
        assert_eq!(written.view(&mem).unwrap(), b"namespaceB");
        // A slot memory shorter than len is refused, never read short.
        assert!(written.view(&mem[..9]).is_none());
        // The paired positive: memory exactly len long is fine.
        assert_eq!(written.view(&mem[..10]).unwrap(), b"namespaceB");
    }
}
