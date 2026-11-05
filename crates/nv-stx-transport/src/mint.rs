//! The broker's sealed `TypedBuf` constructor (SEAM-09 §3.4, 0.7). Sealed since 0.14 by a `&BufferSeal` argument
//! (INV-TR-45): only crates that declare `nv-stx-buffer-seal` can obtain one, and SEAM-01 `[first-party.confined]`
//! allows only this crate and `nv-stx-kernel-buffers` (the kernel's buffer broker; CT-WS-66). Pure: no I/O.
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
//!     nv_stx_transport::mint::mint::<Raw>(&nv_stx_buffer_seal::issue(), slot, 0, 4096, scope, 0).unwrap()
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
//!     nv_stx_transport::mint::mint::<Raw>(&nv_stx_buffer_seal::issue(), slot, 0, 4096, scope, 0)
//! }
//! ```
//!
//! The kernel's write count (0.9, rule (g)) exists only on `Unverified` buffers, so a length cannot move after a
//! sealed verifier typed the buffer `Verified`:
//!
//! ```compile_fail,E0599
//! use nv_stx_transport::class::{Raw, TypedBuf, Verified};
//! fn grow(b: &mut TypedBuf<Raw, Verified>) {
//!     let _ = b.set_written(&nv_stx_buffer_seal::issue(), 10);
//! }
//! ```
//!
//! The paired positive: on an `Unverified` buffer the call compiles.
//!
//! ```
//! use nv_stx_transport::class::{Raw, TypedBuf, Unverified};
//! fn grow(b: &mut TypedBuf<Raw, Unverified>) {
//!     let _ = b.set_written(&nv_stx_buffer_seal::issue(), 10);
//! }
//! ```

use crate::class::{BufferClass, OwnerScope, SlotRef, TypedBuf, Unverified};
use crate::state::{Event, Refused, Slot, SlotState};
use nv_stx_buffer_seal::BufferSeal;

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
    /// `TypedBuf::set_written` was asked to lower the length (0.9, rule (g)): the count only grows.
    WrittenBelowLen { len: u64, n: u64 },
}

/// Allocate `slot` (index `index`, `capacity` bytes) to `scope` and return its buffer, `len` bytes valid. `_seal` is
/// the proof that the caller may mint (SEAM-09 0.14, INV-TR-45); it carries no data.
///
/// # Errors
/// [`MintError`]; nothing changes on a refusal.
pub fn mint<C: BufferClass>(
    _seal: &BufferSeal,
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
        capacity,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::class::{Raw, Verified};
    use crate::verify::{RecordCheck, RecordFacts, VerifyError, seal_record};
    use nv_stx_buffer_seal::issue;
    use nv_stx_types::generation::Generation;
    use nv_stx_types::id::{NamespaceId, RequestId, TenantId};

    type Sealed = Result<TypedBuf<Raw, Verified>, (TypedBuf<Raw, Unverified>, VerifyError)>;

    /// CT-TR-56 (INV-TR-45, 0.14; SEAM-01 CT-WS-66): the signature pin. Each sealed entry point is coerced to a fn
    /// pointer that takes `&BufferSeal` (first, or right after the receiver), so dropping the seal parameter (mutant
    /// M-seal-param-dropped) fails to compile here, not silently in review.
    #[test]
    fn ct_tr_56_every_sealed_entry_point_takes_a_buffer_seal() {
        let _mint: fn(
            &BufferSeal,
            &mut Slot,
            u32,
            u64,
            OwnerScope,
            u64,
        ) -> Result<TypedBuf<Raw, Unverified>, MintError> = mint::<Raw>;
        let _seal: fn(
            &BufferSeal,
            TypedBuf<Raw, Unverified>,
            &[u8],
            &RecordFacts,
            &RecordCheck<'_>,
        ) -> Sealed = seal_record;
        let _written: fn(
            &mut TypedBuf<Raw, Unverified>,
            &BufferSeal,
            u64,
        ) -> Result<(), MintError> = TypedBuf::<Raw, Unverified>::set_written;
    }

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
        let e = mint::<Raw>(&issue(), &mut s, 0, 4096, scope(2, 2), 0)
            .err()
            .unwrap();
        assert_eq!(
            e,
            MintError::StaleOwnerGeneration {
                presented: 2,
                expected: 1
            }
        );
        assert_eq!((s.state(), s.owner_gen()), (SlotState::Cleared, 0));
        let b = mint::<Raw>(&issue(), &mut s, 0, 4096, scope(2, 1), 0).unwrap();
        assert_eq!(b.slot().owner_gen().get(), 1);
        assert_eq!((s.state(), s.owner_gen()), (SlotState::Owned, 1));
        clear(&mut s);
        // The replayed first scope is stale now.
        let e = mint::<Raw>(&issue(), &mut s, 0, 4096, scope(2, 1), 0)
            .err()
            .unwrap();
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
        let b = mint::<Raw>(&issue(), &mut s, 0, 4096, scope(9, 2), 0).unwrap();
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
        let _first = mint::<Raw>(&issue(), &mut s, 7, 4096, scope(2, 1), 0).unwrap();
        // A second mint for the same allocation, even with the next generation, is refused.
        let e = mint::<Raw>(&issue(), &mut s, 7, 4096, scope(2, 2), 0)
            .err()
            .unwrap();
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
                let e = mint::<Raw>(&issue(), &mut st, 7, 4096, scope(2, g), 0)
                    .err()
                    .unwrap();
                assert_eq!(e, MintError::SlotNotCleared(before.state()));
                assert_eq!(st, before);
            }
        }
        // The paired positive: the same slot after Clearing -> Zeroed mints, under the next generation.
        s.apply(Event::Zeroed).unwrap();
        let b = mint::<Raw>(&issue(), &mut s, 7, 4096, scope(5, 2), 0).unwrap();
        assert_eq!(b.slot().index(), 7);
    }

    // Rule (d): len == capacity mints; capacity + 1 is refused, with the slot unchanged.
    #[test]
    fn ct_tr_54_len_is_bounded_by_the_capacity() {
        let mut s = Slot::new();
        let e = mint::<Raw>(&issue(), &mut s, 0, 4096, scope(2, 1), 4097)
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
        let b = mint::<Raw>(&issue(), &mut s, 0, 4096, scope(2, 1), 4096).unwrap();
        assert_eq!(b.len(), 4096);
        // The largest values do not overflow the check.
        let mut t = Slot::new();
        assert!(mint::<Raw>(&issue(), &mut t, 0, u64::MAX, scope(2, 1), u64::MAX).is_ok());
    }

    // Rule (g), 0.9: the write count only grows (a decrease is refused; equal and larger are accepted), with the
    // buffer unchanged on a refusal.
    #[test]
    fn ct_tr_54_set_written_is_monotonic() {
        let mut s = Slot::new();
        let mut b = mint::<Raw>(&issue(), &mut s, 0, 4096, scope(2, 1), 0).unwrap();
        b.set_written(&issue(), 100).unwrap();
        assert_eq!(b.len(), 100);
        assert_eq!(
            b.set_written(&issue(), 99),
            Err(MintError::WrittenBelowLen { len: 100, n: 99 })
        );
        assert_eq!(b.len(), 100);
        // the paired positives: the same value, then a larger one
        b.set_written(&issue(), 100).unwrap();
        b.set_written(&issue(), 101).unwrap();
        assert_eq!(b.len(), 101);
    }

    // Rule (g): the bound is the capacity mint recorded, not a caller argument: capacity + 1 is refused and the buffer
    // is unchanged; capacity itself is accepted. A buffer minted with a smaller slot cannot be raised past that slot.
    #[test]
    fn ct_tr_54_set_written_is_bounded_by_the_recorded_capacity() {
        let mut s = Slot::new();
        let mut b = mint::<Raw>(&issue(), &mut s, 0, 4096, scope(2, 1), 10).unwrap();
        assert_eq!(
            b.set_written(&issue(), 4097),
            Err(MintError::LenExceedsCapacity {
                len: 4097,
                capacity: 4096
            })
        );
        assert_eq!(b.len(), 10);
        b.set_written(&issue(), 4096).unwrap();
        assert_eq!(b.len(), 4096);
        let mut t = Slot::new();
        let mut small = mint::<Raw>(&issue(), &mut t, 1, 16, scope(2, 1), 0).unwrap();
        assert!(small.set_written(&issue(), 17).is_err());
        small.set_written(&issue(), 16).unwrap();
        // the largest values do not overflow the checks
        let mut u = Slot::new();
        let mut big = mint::<Raw>(&issue(), &mut u, 2, u64::MAX, scope(2, 1), 0).unwrap();
        big.set_written(&issue(), u64::MAX).unwrap();
    }

    // Rules (e) and (g): a view taken after set_written is bounded by the new length, never by the slot memory.
    #[test]
    fn ct_tr_54_a_view_after_set_written_is_bounded_by_the_new_len() {
        let mut mem = vec![0u8; 4096];
        let mut s = Slot::new();
        let mut b = mint::<Raw>(&issue(), &mut s, 0, 4096, scope(2, 1), 0).unwrap();
        assert_eq!(b.view(&mem).unwrap(), &[] as &[u8]);
        mem[..5].copy_from_slice(b"hello");
        b.set_written(&issue(), 5).unwrap();
        assert_eq!(b.view(&mem).unwrap(), b"hello");
        mem[5..11].copy_from_slice(b" world");
        b.set_written(&issue(), 11).unwrap();
        assert_eq!(b.view(&mem).unwrap(), b"hello world");
        // a slot memory shorter than the new len is refused, never read short; exactly len is fine
        assert!(b.view(&mem[..10]).is_none());
        assert_eq!(b.view(&mem[..11]).unwrap(), b"hello world");
    }

    // Rules (e) and (f): a view is exactly the bytes the owner wrote. A reused slot still holding the previous
    // namespace's bytes (the kernel's zeroing is checked in the kernel; here the memory is deliberately left dirty)
    // shows none of them through a fresh buffer, and only what the new owner wrote through a written one.
    #[test]
    fn ct_tr_54_a_view_is_bounded_by_len() {
        let mut mem = vec![0xA5u8; 4096]; // namespace A's bytes, left behind
        let mut s = Slot::new();
        let a = mint::<Raw>(&issue(), &mut s, 0, 4096, scope(1, 1), 4096).unwrap();
        assert_eq!(a.view(&mem).unwrap().len(), 4096);
        clear(&mut s);
        // Namespace B, fresh: len 0, so nothing of A is visible.
        let fresh = mint::<Raw>(&issue(), &mut s, 0, 4096, scope(2, 2), 0).unwrap();
        assert_eq!(fresh.view(&mem).unwrap(), &[] as &[u8]);
        // B writes 10 bytes; the broker's buffer for them shows exactly those 10, never A's tail.
        mem[..10].copy_from_slice(b"namespaceB");
        let mut t = Slot::new();
        let written = mint::<Raw>(&issue(), &mut t, 0, 4096, scope(2, 1), 10).unwrap();
        assert_eq!(written.view(&mem).unwrap(), b"namespaceB");
        // A slot memory shorter than len is refused, never read short.
        assert!(written.view(&mem[..9]).is_none());
        // The paired positive: memory exactly len long is fine.
        assert_eq!(written.view(&mem[..10]).unwrap(), b"namespaceB");
    }
}
