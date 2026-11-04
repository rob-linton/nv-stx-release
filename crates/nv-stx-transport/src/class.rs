//! Typed buffers (SEAM-09 §3.4): one class and one verification state per buffer, fixed by the type.
//!
//! A buffer's class changes only through a provider call that consumes it and returns a new buffer; there is no
//! `From`, `Into`, `Clone` or cast between classes or verification states. Only sealed constructors mint
//! `Verified` (the record verifiers, the permit matcher and the LB relay-window constructor arrive with their
//! owners); nothing outside this crate can construct a `TypedBuf` at all.
//!
//! The slot reference here is the slot's index and owner generation. Its refcounted binding into the broker ledger
//! arrives with the kernel broker (`crates/nv-stx-kernel/src/resources/buffers/`); this module is the typestate.
//!
//! # CT-TR-01: no conversion between classes
//!
//! A compressed buffer is not a raw one: there is no conversion.
//!
//! ```compile_fail,E0308
//! use nv_stx_transport::class::{Compressed, Raw, TypedBuf};
//! fn decompress_by_magic(b: TypedBuf<Compressed>) -> TypedBuf<Raw> {
//!     b
//! }
//! ```
//!
//! ```compile_fail,E0277
//! use nv_stx_transport::class::{Compressed, Raw, TypedBuf};
//! fn decompress_by_into(b: TypedBuf<Compressed>) -> TypedBuf<Raw> {
//!     b.into()
//! }
//! ```
//!
//! The twin that keeps the class compiles:
//!
//! ```
//! use nv_stx_transport::class::{Compressed, TypedBuf};
//! fn pass_through(b: TypedBuf<Compressed>) -> TypedBuf<Compressed> {
//!     b
//! }
//! ```
//!
//! # CT-TR-02: only verified raw bytes reach a client or the relay producer
//!
//! ```compile_fail,E0308
//! use nv_stx_transport::class::{ClientEgress, Raw, TypedBuf, Unverified};
//! fn leak(e: &mut impl ClientEgress, b: TypedBuf<Raw, Unverified>) {
//!     let _ = e.send(b);
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use nv_stx_transport::class::{ClientEgress, Encrypted, TypedBuf, Verified};
//! fn ciphertext_to_client(e: &mut impl ClientEgress, b: TypedBuf<Encrypted, Verified>) {
//!     let _ = e.send(b);
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use nv_stx_transport::class::{Raw, RelayProducer, TypedBuf, Unverified};
//! fn relay_unverified(p: &mut impl RelayProducer, b: TypedBuf<Raw, Unverified>) {
//!     let _ = p.produce(b);
//! }
//! ```
//!
//! The twin with verified raw bytes compiles:
//!
//! ```
//! use nv_stx_transport::class::{ClientEgress, Raw, RelayProducer, TypedBuf, Verified};
//! fn serve(e: &mut impl ClientEgress, b: TypedBuf<Raw, Verified>) {
//!     let _ = e.send(b);
//! }
//! fn relay(p: &mut impl RelayProducer, b: TypedBuf<Raw, Verified>) {
//!     let _ = p.produce(b);
//! }
//! ```
//!
//! # Nobody outside the crate mints a buffer
//!
//! ```compile_fail,E0599
//! use nv_stx_transport::class::{OwnerScope, Raw, SlotRef, TypedBuf, Verified};
//! fn forge(s: SlotRef, o: OwnerScope) -> TypedBuf<Raw, Verified> {
//!     TypedBuf::<Raw, Verified>::new(s, o, 0)
//! }
//! ```
//!
//! ```compile_fail,E0451
//! use nv_stx_transport::class::{OwnerScope, Raw, SlotRef, TypedBuf, Verified};
//! fn forge(slot: SlotRef, scope: OwnerScope) -> TypedBuf<Raw, Verified> {
//!     TypedBuf { slot, scope, len: 0, _p: core::marker::PhantomData }
//! }
//! ```

use core::marker::PhantomData;

use nv_stx_types::generation::{ExecutionGeneration, OwnershipGeneration};
use nv_stx_types::id::{NamespaceId, RequestId, TenantId};

/// The SEAM-02 payload-class codes (family 0x04); 0x0000 is invalid.
#[repr(u16)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BufferClassTag {
    Raw = 0x0401,
    Compressed = 0x0402,
    Encrypted = 0x0403,
    Metadata = 0x0404,
}

mod sealed {
    pub trait Sealed {}
}

/// A buffer class. Sealed: only the four classes of this module exist.
pub trait BufferClass: sealed::Sealed + Send + Sync + 'static {
    const TAG: BufferClassTag;
}

// The markers are uninhabited; `Debug` lets a `TypedBuf` (which never prints bytes) appear in refusals and test output.
/// Logical object bytes, or a stored record with compression and encryption `none`.
#[derive(Debug)]
pub enum Raw {}
/// The outermost representation is a codec output (CP-010).
#[derive(Debug)]
pub enum Compressed {}
/// The outermost representation is AEAD ciphertext (CP-011).
#[derive(Debug)]
pub enum Encrypted {}
/// Manifest pages, record headers, bounded metadata payloads.
#[derive(Debug)]
pub enum Metadata {}

macro_rules! class {
    ($t:ty, $tag:ident) => {
        impl sealed::Sealed for $t {}
        impl BufferClass for $t {
            const TAG: BufferClassTag = BufferClassTag::$tag;
        }
    };
}
class!(Raw, Raw);
class!(Compressed, Compressed);
class!(Encrypted, Encrypted);
class!(Metadata, Metadata);

/// Verification typestate: not yet verified (the default).
#[derive(Debug)]
pub enum Unverified {}
/// Verification typestate: verified by a sealed constructor.
#[derive(Debug)]
pub enum Verified {}

/// The owner label of a slot (§3.4). Every field is checked on every lease, notice and release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OwnerScope {
    pub tenant: TenantId,
    pub namespace: NamespaceId,
    pub request: RequestId,
    pub execution_gen: ExecutionGeneration,
    pub owner_gen: OwnershipGeneration,
}

/// A reference to one broker slot: its index and the ownership generation it was leased under.
#[derive(Debug, PartialEq, Eq)]
pub struct SlotRef {
    index: u32,
    owner_gen: OwnershipGeneration,
}

impl SlotRef {
    pub fn index(&self) -> u32 {
        self.index
    }
    pub fn owner_gen(&self) -> OwnershipGeneration {
        self.owner_gen
    }
    #[cfg(any(test, feature = "mint"))]
    pub(crate) fn new(index: u32, owner_gen: OwnershipGeneration) -> Self {
        Self { index, owner_gen }
    }
}

/// A typed buffer: one class `C`, one verification state `V`, one owner scope.
// SEAM-09 INV-TR-01: exactly one class, one owner scope and one ownership generation per buffer.
#[derive(Debug)]
pub struct TypedBuf<C: BufferClass, V = Unverified> {
    slot: SlotRef,
    scope: OwnerScope,
    /// Where this buffer's bytes start in the slot: 0 unless [`TypedBuf::narrow`]ed (0.12).
    offset: u64,
    len: u64,
    /// The slot's capacity, recorded at mint (0.9): the bound of every `set_written`, never a caller argument.
    capacity: u64,
    _p: PhantomData<(C, V)>,
}

impl<C: BufferClass, V> TypedBuf<C, V> {
    /// Only this crate's sealed paths will mint buffers (the broker and the sealed verifiers, as they arrive). Until
    /// then the constructor exists only for this crate's tests, so no build has any way to mint a buffer. Its
    /// capacity is `len`; a test that needs more room mints through `crate::mint::mint`.
    #[cfg(test)]
    pub(crate) fn new(slot: SlotRef, scope: OwnerScope, len: u64) -> Self {
        Self {
            slot,
            scope,
            offset: 0,
            len,
            capacity: len,
            _p: PhantomData,
        }
    }
    pub fn class(&self) -> BufferClassTag {
        C::TAG
    }
    pub fn scope(&self) -> &OwnerScope {
        &self.scope
    }
    pub fn slot(&self) -> &SlotRef {
        &self.slot
    }
    pub fn len(&self) -> u64 {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// The slot capacity recorded at mint: the bound of `len` (§3.4 rules (d) and (g)).
    pub fn capacity(&self) -> u64 {
        self.capacity
    }
    /// Where this buffer's bytes start in its slot: 0 unless narrowed (0.12).
    pub fn offset(&self) -> u64 {
        self.offset
    }
    /// This buffer's bytes in its slot memory: exactly `[offset, offset + len)`, never more. `None` when `slot_mem` is
    /// shorter than that (or a bound does not fit `usize`).
    // SEAM-09 INV-TR-05: a view never reaches past what the current owner wrote, so a reused slot's earlier bytes
    // stay out of reach (§3.4 rule, 0.7, (e) and (f)).
    pub fn view<'m>(&self, slot_mem: &'m [u8]) -> Option<&'m [u8]> {
        let start = usize::try_from(self.offset).ok()?;
        let end = start.checked_add(usize::try_from(self.len).ok()?)?;
        slot_mem.get(start..end)
    }
}

impl<C: BufferClass> TypedBuf<C, Verified> {
    /// The `[start, start + len)` part of this buffer (§3.4 "Narrowing", 0.12): the same slot, class, owner scope and
    /// verification state, over a sub-range of the bytes it already covers. It only shrinks: a range outside the
    /// buffer, or one whose end overflows, is refused and the buffer comes back unchanged.
    ///
    /// Only a `Verified` buffer narrows: its length is final (`set_written` exists only on `Unverified`), so a narrowed
    /// buffer can never grow back past its range (INV-TR-06). An `Unverified` buffer cannot be narrowed:
    ///
    /// ```compile_fail,E0599
    /// use nv_stx_transport::class::{Raw, TypedBuf, Unverified};
    /// fn widen_later(b: TypedBuf<Raw, Unverified>) {
    ///     let _ = b.narrow(1, 1);
    /// }
    /// ```
    ///
    /// The paired positive, on a `Verified` buffer:
    ///
    /// ```
    /// use nv_stx_transport::class::{Raw, TypedBuf, Verified};
    /// fn tail(b: TypedBuf<Raw, Verified>) -> Option<TypedBuf<Raw, Verified>> {
    ///     let n = b.len();
    ///     b.narrow(1, n.checked_sub(1)?).ok()
    /// }
    /// ```
    ///
    /// # Errors
    /// [`NarrowError::OutOfRange`], with the buffer unchanged.
    #[allow(
        clippy::result_large_err,
        reason = "a refusal hands the buffer back by value, so its holder keeps the slot; boxing it would allocate on \
                  the no-allocation data path (SEAM-09 0.12)"
    )]
    pub fn narrow(self, start: u64, len: u64) -> Result<Self, (Self, NarrowError)> {
        // SEAM-09 INV-TR-46: shrink only, checked u64; class, scope and verification state are the type's and stay
        let fits = start.checked_add(len).is_some_and(|end| end <= self.len);
        let Some(offset) = self.offset.checked_add(start).filter(|_| fits) else {
            let e = NarrowError::OutOfRange {
                start,
                len,
                buf_len: self.len,
            };
            return Err((self, e));
        };
        Ok(Self {
            offset,
            len,
            ..self
        })
    }

    /// Re-types a buffer the sealed record verifier has just checked (`crate::verify::seal_record`). Crate-private and
    /// behind `mint`: no other path to `Verified` exists.
    #[cfg(any(test, feature = "mint"))]
    pub(crate) fn sealed_from(b: TypedBuf<C, Unverified>) -> Self {
        Self {
            slot: b.slot,
            scope: b.scope,
            offset: b.offset,
            len: b.len,
            capacity: b.capacity,
            _p: PhantomData,
        }
    }
}

/// Why [`TypedBuf::narrow`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NarrowError {
    /// `[start, start + len)` is not inside the buffer's `len` bytes, or its end overflows.
    OutOfRange { start: u64, len: u64, buf_len: u64 },
}

impl<C: BufferClass> TypedBuf<C, Unverified> {
    /// The broker constructor's body (`crate::mint::mint`): `Unverified` only, so no build can mint `Verified`.
    #[cfg(any(test, feature = "mint"))]
    pub(crate) fn unverified(slot: SlotRef, scope: OwnerScope, len: u64, capacity: u64) -> Self {
        Self {
            slot,
            scope,
            offset: 0,
            len,
            capacity,
            _p: PhantomData,
        }
    }

    /// The kernel broker's write count (§3.4 rule (g), 0.9): raises `len` to `n`, the bytes the broker has now written
    /// for this owner, when `len ≤ n ≤ capacity` (the capacity `mint` recorded). A decrease or a value above the
    /// capacity is refused and the buffer is unchanged. Only on `Unverified` buffers and only behind `mint` (so only
    /// the kernel can call it); `&mut self`, so no view of this buffer is outstanding while `len` moves.
    ///
    /// The buffer cannot know which bytes were written: the kernel raises `len` only over bytes it wrote for this
    /// owner, and the INV-TR-05 clear before every `mint` means even a wrong value exposes only zeros or this owner's
    /// bytes, never another owner's.
    ///
    /// # Errors
    /// [`crate::mint::MintError::WrittenBelowLen`] or [`crate::mint::MintError::LenExceedsCapacity`].
    #[cfg(any(test, feature = "mint"))]
    pub fn set_written(&mut self, n: u64) -> Result<(), crate::mint::MintError> {
        // Rule (g) of §3.4 (0.9): the length only grows, so bytes already handed to this owner's readers never shrink.
        if n < self.len {
            return Err(crate::mint::MintError::WrittenBelowLen { len: self.len, n });
        }
        // SEAM-09 INV-TR-01: never more bytes than the slot holds, bounded by the capacity recorded at mint (rule (d)).
        // An Unverified buffer is never narrowed, so its offset is 0 and len counts from the slot's first byte.
        if n > self.capacity {
            return Err(crate::mint::MintError::LenExceedsCapacity {
                len: n,
                capacity: self.capacity,
            });
        }
        self.len = n;
        Ok(())
    }
}

/// An opaque receipt for bytes handed to a sink.
#[derive(Debug, PartialEq, Eq)]
pub struct SendTicket(u64);

impl SendTicket {
    pub fn get(&self) -> u64 {
        self.0
    }
}

/// The only sink that may emit bytes to a client (TLS socket or cuObject GET).
// SEAM-09 INV-TR-22: bytes from an unauthenticated decrypted buffer never reach a client.
pub trait ClientEgress {
    fn send(
        &mut self,
        buf: TypedBuf<Raw, Verified>,
    ) -> Result<SendTicket, crate::error::TransportError>;
}

/// The TL-01 relay producer: it sends verified logical bytes only (MVP §12 L946).
pub trait RelayProducer {
    fn produce(
        &mut self,
        buf: TypedBuf<Raw, Verified>,
    ) -> Result<SendTicket, crate::error::TransportError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_types::generation::Generation;

    fn scope() -> OwnerScope {
        OwnerScope {
            tenant: TenantId::from_bytes([1; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
            request: RequestId::from_bytes([3; 16]).unwrap(),
            execution_gen: Generation::FIRST,
            owner_gen: Generation::FIRST,
        }
    }

    #[test]
    fn a_buffer_carries_its_class_scope_and_length() {
        let b: TypedBuf<Compressed> =
            TypedBuf::new(SlotRef::new(4, Generation::FIRST), scope(), 4096);
        assert_eq!(b.class(), BufferClassTag::Compressed);
        assert_eq!(b.class() as u16, 0x0402);
        assert_eq!(b.len(), 4096);
        assert_eq!(b.slot().index(), 4);
        assert_eq!(*b.scope(), scope());
        // The tags are the SEAM-02 payload-class family, the window header's `class` range.
        for (t, code) in [
            (Raw::TAG, 0x0401u16),
            (Compressed::TAG, 0x0402),
            (Encrypted::TAG, 0x0403),
            (Metadata::TAG, 0x0404),
        ] {
            assert_eq!(t as u16, code);
            assert!((crate::window::CLASS_MIN..=crate::window::CLASS_MAX).contains(&code));
        }
    }

    struct Sink(u64);
    impl ClientEgress for Sink {
        fn send(
            &mut self,
            buf: TypedBuf<Raw, Verified>,
        ) -> Result<SendTicket, crate::error::TransportError> {
            self.0 += buf.len();
            Ok(SendTicket(self.0))
        }
    }

    #[test]
    fn a_verified_raw_buffer_reaches_the_sink() {
        let mut s = Sink(0);
        let b: TypedBuf<Raw, Verified> =
            TypedBuf::new(SlotRef::new(0, Generation::FIRST), scope(), 10);
        assert_eq!(s.send(b).unwrap().get(), 10);
    }

    fn verified(len: u64) -> TypedBuf<Raw, Verified> {
        TypedBuf::new(SlotRef::new(3, Generation::FIRST), scope(), len)
    }

    // CT-TR-57 (INV-TR-46): a range inside the buffer narrows, and the view is exactly those bytes; twice composes.
    #[test]
    fn ct_tr_57_narrowing_views_exactly_the_sub_range() {
        let mem: Vec<u8> = (0u8..=99).collect();
        let b = verified(100);
        let n = b.narrow(10, 20).unwrap();
        assert_eq!((n.offset(), n.len()), (10, 20));
        assert_eq!(n.view(&mem).unwrap(), &mem[10..30]);
        let m = n.narrow(5, 3).unwrap();
        assert_eq!((m.offset(), m.len()), (15, 3));
        assert_eq!(m.view(&mem).unwrap(), &[15u8, 16, 17]);
        // the whole buffer and the empty range at its end are inside it
        assert_eq!(verified(100).narrow(0, 100).unwrap().len(), 100);
        assert!(verified(100).narrow(100, 0).unwrap().is_empty());
        // a slot memory shorter than offset + len is refused, never read short
        assert!(
            verified(100)
                .narrow(90, 10)
                .unwrap()
                .view(&mem[..99])
                .is_none()
        );
    }

    // CT-TR-57 (INV-TR-46): narrowing only shrinks. Past the end, or an overflowing end, is refused with the buffer
    // unchanged; class, scope, slot and verification state are kept on success.
    #[test]
    fn ct_tr_57_narrowing_refuses_growth_and_keeps_the_label() {
        for (start, len) in [(0, 101), (1, 100), (101, 0), (u64::MAX, 1), (1, u64::MAX)] {
            let (back, e) = verified(100).narrow(start, len).err().unwrap();
            assert_eq!(
                e,
                NarrowError::OutOfRange {
                    start,
                    len,
                    buf_len: 100
                }
            );
            assert_eq!((back.offset(), back.len()), (0, 100));
        }
        // a narrowed buffer cannot be widened back
        let n = verified(100).narrow(10, 20).unwrap();
        assert!(n.narrow(0, 21).is_err());
        // the paired positive keeps every label: the type keeps Raw and Verified, the values keep scope and slot
        let n: TypedBuf<Raw, Verified> = verified(100).narrow(10, 20).unwrap();
        assert_eq!(*n.scope(), scope());
        assert_eq!(n.slot().index(), 3);
        assert_eq!(n.slot().owner_gen(), Generation::FIRST);
        assert_eq!(n.class(), BufferClassTag::Raw);
    }
}
