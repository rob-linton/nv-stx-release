//! The host-memory buffer broker (WP-D0-13 S1.2; SEAM-09 §3.4-§3.6, L77): the kernel's authority and lifetime
//! ledger for pooled host slots.
//!
//! A kernel crate, re-exported unchanged as `nv_stx_kernel::resources::buffers` (kernel feature `buffers`); its only
//! first-party dependent is nv-stx-kernel (SEAM-01 §3.5, 0.69). It is the only kernel code that declares
//! nv-stx-buffer-seal, so the only kernel code that can call the sealed `TypedBuf` entry points (SEAM-09 INV-TR-45).
//!
//! CT-WS-66, the XO's Q4 PRESERVE: in a holder, a crate-local macro that shadows `vec!` and issues the seal compiles
//! and mints. nv-stx-kernel's doctest D6a, the same macro in a crate that does not declare nv-stx-buffer-seal, is the
//! DENY half (E0433): the declaration refuses it, not the macro. (A doctest, because `check-layers` refuses a
//! `macro_rules!` that takes a std macro's name in code.)
//! ```
//! use nv_stx_transport::class::{OwnerScope, Raw};
//! use nv_stx_transport::mint::mint;
//! use nv_stx_transport::state::Slot;
//! use nv_stx_types::generation::{ExecutionGeneration, OwnershipGeneration};
//! use nv_stx_types::id::{NamespaceId, RequestId, TenantId};
//! macro_rules! vec {
//!     ($slot:expr, $scope:expr) => {
//!         mint::<Raw>(&::nv_stx_buffer_seal::issue(), $slot, 3, 4096, $scope, 0)
//!     };
//! }
//! let first = OwnershipGeneration::new(1).unwrap();
//! let scope = OwnerScope {
//!     tenant: TenantId::from_bytes([1; 16]).unwrap(),
//!     namespace: NamespaceId::from_bytes([1; 16]).unwrap(),
//!     request: RequestId::from_bytes([1; 16]).unwrap(),
//!     execution_gen: ExecutionGeneration::new(1).unwrap(),
//!     owner_gen: first,
//! };
//! let mut s = Slot::new();
//! let b = vec!(&mut s, scope).unwrap();
//! assert_eq!((b.slot().index(), b.capacity(), b.len()), (3, 4096, 0));
//! assert_eq!((b.slot().owner_gen(), b.scope().owner_gen), (first, first));
//! assert_eq!(s.owner_gen(), 1);
//! ```
//!
//! - **Pools, allocated once.** A [`HostPool`] is built from a budget (`slots × slot_bytes`) and allocates every slot's
//!   memory at construction, aligned without `unsafe` (each slot over-allocates `align − 1` bytes; its window's offset
//!   is exact address arithmetic, checked to fit when the pool is built). Nothing is allocated or registered per object (SEAM-09 L480, MVP §18 L1229): a grant pops a free
//!   slot, a release pushes it back.
//! - **Authority.** [`HostPool::grant`] takes a kernel-minted [`RequestContext`] (only the kernel can mint one,
//!   INV-DM-09) and derives the owner's tenant, namespace and request from it; the pool supplies the slot's next
//!   ownership generation itself. No API accepts a namespace, a request or a generation from the caller (SEAM-09
//!   L77: leases only under a current scoped capability).
//! - **Lifecycle.** A grant mints the slot's `TypedBuf` through `nv_stx_transport::mint` (`Cleared` → `Owned`, the
//!   next `owner_gen`, `len` 0); the holder fills it in `Owned` through [`HostLease::write`] or
//!   [`HostLease::spare`] + [`HostLease::commit`], which raise `len` with `set_written` (SEAM-09 0.9 rule (g)). A
//!   release zeroes every byte this owner could have written (`[0, hwm)`, which covers a provider's spill past the
//!   committed length), then `Release` → `Clearing` → `Zeroed` → `Cleared`: the kernel's INV-TR-05 clear duty.
//! - **Exhaustion** refuses with `TR_BACKPRESSURE` and allocates nothing (SEAM-09 §6 L1152).
//!
//! Host leases carry no `owner_tag` (that is `RegisteredBufferLease`'s, §3.6). Registered (DMA) memory and
//! `TransferBroker::submit`/`poll` are CP-015's, later.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use nv_stx_buffer_seal::issue;
use nv_stx_transport::class::{NarrowError, OwnerScope, Raw, TypedBuf, Unverified, Verified};
use nv_stx_transport::error::TransportError;
use nv_stx_transport::mint::{MintError, mint};
use nv_stx_transport::state::{Event, Slot};
pub use nv_stx_transport::verify::{CheckRange, RecordCheck, RecordFacts, RecordRepr, VerifyError};
use nv_stx_transport::verify::{WindowCrcs, seal_record, seal_record_windows};
use nv_stx_types::context::RequestContext;
use nv_stx_types::generation::{ExecutionGeneration, OwnershipGeneration};

/// Why a pool configuration was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolConfigError {
    /// The budget holds no slot, or a slot is empty.
    ZeroSlots,
    /// More slots than a `u32` index can name.
    TooManySlots,
    /// `align` is not a power of two.
    BadAlign,
    /// `slot_bytes + align - 1` does not fit the platform's sizes.
    Overflow,
    /// An allocated block holds no `align`-aligned `slot_bytes` window (cannot happen for a block of
    /// `slot_bytes + align - 1` bytes; refused rather than assumed).
    NoAlignedWindow,
}

/// A pool's shape: `slots` slots of `slot_bytes` bytes, each starting at an `align`-aligned address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolConfig {
    /// Number of slots.
    pub slots: u32,
    /// Bytes per slot (the chunk size; independent of part size and wire window).
    pub slot_bytes: u64,
    /// Alignment of every slot's first byte (a power of two).
    pub align: usize,
}

impl PoolConfig {
    /// The pool a budget allows: `budget_bytes / slot_bytes` slots. A typed configuration value until SEAM-21 has a
    /// budget type (WP-D0-13 plan M1).
    ///
    /// # Errors
    /// [`PoolConfigError`] for an empty slot or budget, too many slots, a bad alignment or an overflow.
    pub fn from_budget(
        budget_bytes: u64,
        slot_bytes: u64,
        align: usize,
    ) -> Result<Self, PoolConfigError> {
        if slot_bytes == 0 {
            return Err(PoolConfigError::ZeroSlots);
        }
        let slots = budget_bytes / slot_bytes;
        let slots = u32::try_from(slots).map_err(|_| PoolConfigError::TooManySlots)?;
        let cfg = Self {
            slots,
            slot_bytes,
            align,
        };
        cfg.check()?;
        Ok(cfg)
    }

    fn check(&self) -> Result<usize, PoolConfigError> {
        if self.slots == 0 || self.slot_bytes == 0 {
            return Err(PoolConfigError::ZeroSlots);
        }
        if !self.align.is_power_of_two() {
            return Err(PoolConfigError::BadAlign);
        }
        let bytes = usize::try_from(self.slot_bytes).map_err(|_| PoolConfigError::Overflow)?;
        bytes
            .checked_add(self.align - 1)
            .ok_or(PoolConfigError::Overflow)
    }
}

/// A snapshot of a pool's counters (plain fields until SEAM-18 has the metric rows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolStats {
    /// Slots in the pool.
    pub slots: u32,
    /// Slots currently leased.
    pub in_use: u64,
    /// Grants made.
    pub grants: u64,
    /// Grants refused for exhaustion (`TR_BACKPRESSURE`).
    pub refusals: u64,
    /// Grants refused for a stale or skipped ownership generation (`TR_STALE_GENERATION`).
    pub stale_refused: u64,
}

/// One slot of the ledger: its state machine, its memory while no lease holds it, and where its aligned window starts.
struct Entry {
    machine: Slot,
    mem: Option<Box<[u8]>>,
    /// The window's first byte inside `mem`, computed once at construction (the heap block never moves).
    offset: usize,
}

/// The offset of the first `align`-aligned byte at or after address `addr`, if a `slot`-byte window starting there
/// fits a `raw`-byte block: exact address arithmetic (`align` is a power of two), never `align_offset`, which may
/// return `usize::MAX`.
fn window_offset(addr: usize, align: usize, raw: usize, slot: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    let offset = addr.wrapping_neg() & mask;
    offset.checked_add(slot).filter(|end| *end <= raw)?;
    Some(offset)
}

impl std::fmt::Debug for Entry {
    // never the bytes (a pool's `{:?}` would otherwise print every free slot): the state and the memory's size only
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("machine", &self.machine)
            .field("mem_bytes", &self.mem.as_ref().map(|m| m.len()))
            .field("offset", &self.offset)
            .finish()
    }
}

#[derive(Debug)]
struct Ledger {
    entries: Vec<Entry>,
    /// Free slot indices; capacity reserved for every slot, so a release never reallocates.
    free: Vec<u32>,
}

#[derive(Debug)]
struct Inner {
    cfg: PoolConfig,
    ledger: Mutex<Ledger>,
    in_use: AtomicU64,
    grants: AtomicU64,
    refusals: AtomicU64,
    stale_refused: AtomicU64,
}

impl Inner {
    /// The ledger, also after a panic elsewhere poisoned the lock: the ledger's own updates are not interrupted by a
    /// panic, so its state stays consistent, and a release must never be skipped.
    fn ledger(&self) -> MutexGuard<'_, Ledger> {
        self.ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A fixed pool of aligned host-memory slots (one per service instance and purpose).
#[derive(Clone, Debug)]
pub struct HostPool {
    inner: Arc<Inner>,
}

impl HostPool {
    /// Builds the pool and allocates all of its memory, once.
    ///
    /// # Errors
    /// [`PoolConfigError`] when the configuration is refused.
    pub fn new(cfg: PoolConfig) -> Result<Self, PoolConfigError> {
        let raw = cfg.check()?;
        let n = usize::try_from(cfg.slots).map_err(|_| PoolConfigError::TooManySlots)?;
        let mut entries = Vec::with_capacity(n);
        let mut free = Vec::with_capacity(n);
        for i in (0..cfg.slots).rev() {
            free.push(i);
        }
        let slot = usize::try_from(cfg.slot_bytes).map_err(|_| PoolConfigError::Overflow)?;
        for _ in 0..n {
            let mem = vec![0u8; raw].into_boxed_slice();
            // every window is proven to fit its block before the pool exists; a grant never computes an offset
            let offset = window_offset(mem.as_ptr().addr(), cfg.align, raw, slot)
                .ok_or(PoolConfigError::NoAlignedWindow)?;
            entries.push(Entry {
                machine: Slot::new(),
                mem: Some(mem),
                offset,
            });
        }
        Ok(Self {
            inner: Arc::new(Inner {
                cfg,
                ledger: Mutex::new(Ledger { entries, free }),
                in_use: AtomicU64::new(0),
                grants: AtomicU64::new(0),
                refusals: AtomicU64::new(0),
                stale_refused: AtomicU64::new(0),
            }),
        })
    }

    /// The pool's shape.
    pub fn config(&self) -> PoolConfig {
        self.inner.cfg
    }

    /// Free slots now: advisory for a scheduler; the grant's result is the truth.
    pub fn available(&self) -> u32 {
        u32::try_from(self.inner.ledger().free.len()).unwrap_or(u32::MAX)
    }

    /// The counters.
    pub fn stats(&self) -> PoolStats {
        PoolStats {
            slots: self.inner.cfg.slots,
            in_use: self.inner.in_use.load(Ordering::Relaxed),
            grants: self.inner.grants.load(Ordering::Relaxed),
            refusals: self.inner.refusals.load(Ordering::Relaxed),
            stale_refused: self.inner.stale_refused.load(Ordering::Relaxed),
        }
    }

    /// Leases a slot to the request `ctx` names, for execution generation `execution_gen`. The tenant, namespace and
    /// request come from the kernel-minted context; the ownership generation is the slot's next.
    ///
    /// # Errors
    /// `TR_BACKPRESSURE` when every slot is leased (nothing is allocated to escape).
    pub fn grant(
        &self,
        ctx: &RequestContext,
        execution_gen: ExecutionGeneration,
    ) -> Result<HostLease, TransportError> {
        // SEAM-09 INV-TR-01: one class (Raw) and one OwnerScope per lease, taken whole from the kernel-minted context;
        // no caller supplies a tenant, namespace, request or generation
        let scope = ctx.scope();
        self.grant_scope(
            |owner_gen| OwnerScope {
                tenant: scope.tenant,
                namespace: scope.namespace,
                request: ctx.request_id(),
                execution_gen,
                owner_gen,
            },
            None,
        )
    }

    /// The grant path. `presented` is `None` for every real grant (the pool picks the next generation); only this
    /// module's tests present a generation, to prove a stale or skipped one is refused with the slot unchanged.
    fn grant_scope(
        &self,
        scope_for: impl FnOnce(OwnershipGeneration) -> OwnerScope,
        presented: Option<u64>,
    ) -> Result<HostLease, TransportError> {
        let mut ledger = self.inner.ledger();
        let Some(index) = ledger.free.pop() else {
            // SEAM-09 INV-TR-27: a full pool refuses the new stream; it never allocates or registers to escape
            self.inner.refusals.fetch_add(1, Ordering::Relaxed);
            return Err(TransportError::Backpressure);
        };
        let i = index as usize;
        let next = ledger.entries[i].machine.owner_gen().checked_add(1);
        let generation = presented.or(next).and_then(OwnershipGeneration::new);
        let Some(owner_gen) = generation else {
            // generations exhausted (or none presented): the slot is retired, never relabelled
            return Err(TransportError::Backpressure);
        };
        let scope = scope_for(owner_gen);
        let capacity = self.inner.cfg.slot_bytes;
        // SEAM-09 INV-TR-05: only a Cleared slot is minted, and mint applies Allocate itself, so a reused slot has been
        // released and zeroed before this owner gets it
        match mint::<Raw>(
            &issue(),
            &mut ledger.entries[i].machine,
            index,
            capacity,
            scope,
            0,
        ) {
            Ok(buf) => {
                let mem = ledger.entries[i].mem.take();
                let offset = ledger.entries[i].offset;
                drop(ledger);
                let Some(mem) = mem else {
                    // a Cleared slot always holds its memory; refuse rather than hand out a slot without it
                    return Err(TransportError::Backpressure);
                };
                self.inner.grants.fetch_add(1, Ordering::Relaxed);
                self.inner.in_use.fetch_add(1, Ordering::Relaxed);
                Ok(HostLease {
                    core: LeaseCore {
                        pool: Arc::clone(&self.inner),
                        index,
                        owner_gen: buf.slot().owner_gen().get(),
                        mem: Some(mem),
                        offset,
                        hwm: 0,
                    },
                    buf,
                    pending: 0,
                })
            }
            Err(e) => {
                // a refusal changes nothing: the slot stays Cleared and goes back on the free list
                ledger.free.push(index);
                match e {
                    // SEAM-09 INV-TR-31: a stale or skipped generation is refused and counted, never applied
                    MintError::StaleOwnerGeneration { .. } => {
                        self.inner.stale_refused.fetch_add(1, Ordering::Relaxed);
                        Err(TransportError::StaleGeneration)
                    }
                    _ => Err(TransportError::Backpressure),
                }
            }
        }
    }
}

/// The slot a lease holds: its memory, its ledger handle and the zeroing bound. Dropping it releases the slot (zeroed,
/// then cleared). Shared by [`HostLease`] and [`VerifiedLease`], so re-typing a lease never releases or copies the slot.
struct LeaseCore {
    pool: Arc<Inner>,
    index: u32,
    /// The ownership generation the slot was minted with; only this owner releases it.
    owner_gen: u64,
    mem: Option<Box<[u8]>>,
    offset: usize,
    /// Every byte this owner could have written ends below `hwm` (`write` and `spare` raise it).
    hwm: u64,
}

/// One leased host slot, owned by one request scope. Dropping it releases the slot (zeroed, then cleared).
pub struct HostLease {
    core: LeaseCore,
    buf: TypedBuf<Raw, Unverified>,
    /// The length of the last `spare` region not yet committed.
    pending: u64,
}

impl std::fmt::Debug for HostLease {
    // never the bytes: only the ledger facts
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostLease")
            .field("index", &self.core.index)
            .field("len", &self.buf.len())
            .field("owner_gen", &self.core.owner_gen)
            .field("hwm", &self.core.hwm)
            .finish_non_exhaustive()
    }
}

/// A host slot whose bytes the sealed record verifier has checked (SEAM-09 §3.4 "Record verifier", 0.12): its buffer
/// is `TypedBuf<Raw, Verified>`, and nothing can write to it any more. It holds the slot until it is dropped, so a
/// narrowed buffer's bytes stay in place, unzeroed and unrelabelled, for as long as its holder (the egress) keeps it
/// (INV-TR-13). Dropping it releases the slot exactly as a [`HostLease`] does.
pub struct VerifiedLease {
    core: LeaseCore,
    buf: TypedBuf<Raw, Verified>,
    /// The verifier's per-window CRCs of exactly `buf` as sealed ([`HostLease::into_verified_windowed`]); dropped by
    /// any narrowing that changes the bytes.
    windows: Option<WindowCrcs>,
}

impl std::fmt::Debug for VerifiedLease {
    // never the bytes: only the ledger facts
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedLease")
            .field("index", &self.core.index)
            .field("offset", &self.buf.offset())
            .field("len", &self.buf.len())
            .field("owner_gen", &self.core.owner_gen)
            .finish_non_exhaustive()
    }
}

impl VerifiedLease {
    /// The slot index (diagnostics).
    pub fn index(&self) -> u32 {
        self.core.index
    }

    /// The verified buffer: class, owner scope, generation, offset and `len`.
    pub fn buf(&self) -> &TypedBuf<Raw, Verified> {
        &self.buf
    }

    /// The verified bytes: exactly `[offset, offset + len)` of the slot.
    pub fn view(&self) -> &[u8] {
        self.buf.view(self.core.window()).unwrap_or(&[])
    }

    /// The `[start, start + len)` part of the verified bytes (SEAM-09 0.12 narrowing): the same slot, still verified.
    ///
    /// # Errors
    /// [`NarrowError`] for a range outside the buffer, with the lease returned unchanged.
    #[allow(
        clippy::result_large_err,
        reason = "a refusal hands the lease back by value, so its holder keeps the slot; boxing it would allocate on \
                  the no-allocation data path"
    )]
    pub fn narrow(self, start: u64, len: u64) -> Result<Self, (Self, NarrowError)> {
        let Self { core, buf, windows } = self;
        // the window CRCs describe the sealed bytes from their start: only a narrowing to all of them keeps them
        let windows = windows.filter(|_| start == 0 && len == buf.len());
        match buf.narrow(start, len) {
            Ok(buf) => Ok(Self { core, buf, windows }),
            Err((buf, e)) => Err((Self { core, buf, windows }, e)),
        }
    }

    /// The CRC-32C of each `window`-byte piece of [`VerifiedLease::view`], from its start, as the sealed verifier
    /// computed them in its own pass over these bytes; `None` when it was not asked for that window size, or the lease
    /// was narrowed since. A consumer framing the bytes in those windows uses them instead of a second pass.
    pub fn window_crcs(&self, window: u32) -> Option<&[u32]> {
        self.windows
            .as_ref()
            .filter(|w| w.window() == window && !w.crcs().is_empty())
            .map(WindowCrcs::crcs)
    }

    /// Releases the slot now (the same as dropping the lease).
    pub fn release(self) {}
}

impl LeaseCore {
    fn window(&self) -> &[u8] {
        let mem = self.mem.as_deref().unwrap_or(&[]);
        let len = usize::try_from(self.pool.cfg.slot_bytes).unwrap_or(0);
        self.offset
            .checked_add(len)
            .and_then(|end| mem.get(self.offset..end))
            .unwrap_or(&[])
    }

    fn window_mut(&mut self) -> &mut [u8] {
        let len = usize::try_from(self.pool.cfg.slot_bytes).unwrap_or(0);
        let offset = self.offset;
        let Some(mem) = self.mem.as_deref_mut() else {
            return &mut [];
        };
        match offset.checked_add(len) {
            Some(end) => mem.get_mut(offset..end).unwrap_or(&mut []),
            None => &mut [],
        }
    }

    /// The `[start, start + n)` range of the slot window, checked against the slot, as `usize`s, with its `u64` end.
    fn range(&self, start: u64, n: u64) -> Result<(usize, usize, u64), TransportError> {
        let end = start
            .checked_add(n)
            .filter(|e| *e <= self.pool.cfg.slot_bytes)
            .ok_or(TransportError::DescriptorInvalid)?;
        let s = usize::try_from(start).map_err(|_| TransportError::DescriptorInvalid)?;
        let e = usize::try_from(end).map_err(|_| TransportError::DescriptorInvalid)?;
        Ok((s, e, end))
    }
}

impl HostLease {
    /// The slot index (diagnostics).
    pub fn index(&self) -> u32 {
        self.core.index
    }

    /// The buffer: class, owner scope, generation and `len`.
    pub fn buf(&self) -> &TypedBuf<Raw, Unverified> {
        &self.buf
    }

    /// The bytes this owner has written: exactly `len` bytes, never more (SEAM-09 §3.4 rule (e)).
    pub fn view(&self) -> &[u8] {
        self.buf.view(self.core.window()).unwrap_or(&[])
    }

    /// Checks the bytes this lease holds against the record's committed metadata and, only if every check passes,
    /// re-types the lease [`VerifiedLease`] over the same slot (SEAM-09 §3.4 "Record verifier", 0.12). `header` is the
    /// record header the read returned; `check` carries the RecordDirectoryEntry's facts and CRC (or the window's
    /// block CRCs). The lease passes its own slot memory, so no caller can verify one buffer's bytes against
    /// another's. A host lease is filled synchronously (`write`, or `spare` + `commit`), so its read has completed when
    /// this is called.
    ///
    /// # Errors
    /// The verifier's refusal, with this lease returned unchanged: the caller drops it, which zeroes and clears the
    /// slot, and never hands its bytes out (rule (d)).
    #[allow(
        clippy::result_large_err,
        reason = "a refusal hands the lease back by value, so its slot is cleared on drop (rule (d)); boxing it would \
                  allocate on the no-allocation data path"
    )]
    pub fn into_verified(
        self,
        header: &RecordFacts,
        check: &RecordCheck<'_>,
    ) -> Result<VerifiedLease, (HostLease, VerifyError)> {
        let HostLease { core, buf, pending } = self;
        // SEAM-09 INV-TR-45: the kernel lease verifies its own slot bytes through the sealed verifier
        match seal_record(&issue(), buf, core.window(), header, check) {
            Ok(buf) => Ok(VerifiedLease {
                core,
                buf,
                windows: None,
            }),
            Err((buf, e)) => Err((HostLease { core, buf, pending }, e)),
        }
    }

    /// [`HostLease::into_verified`], with the verifier also computing the CRC-32C of each `window`-byte piece of the
    /// bytes in its one pass over them; [`VerifiedLease::window_crcs`] returns them.
    ///
    /// # Errors
    /// As [`HostLease::into_verified`].
    #[allow(
        clippy::result_large_err,
        reason = "a refusal hands the lease back by value, so its slot is cleared on drop (rule (d)); boxing it would \
                  allocate on the no-allocation data path"
    )]
    pub fn into_verified_windowed(
        self,
        header: &RecordFacts,
        check: &RecordCheck<'_>,
        window: u32,
    ) -> Result<VerifiedLease, (HostLease, VerifyError)> {
        let HostLease { core, buf, pending } = self;
        let mut w = WindowCrcs::new(window);
        // SEAM-09 INV-TR-45: the kernel lease verifies its own slot bytes through the sealed verifier
        match seal_record_windows(&issue(), buf, core.window(), header, check, Some(&mut w)) {
            Ok(buf) => Ok(VerifiedLease {
                core,
                buf,
                windows: Some(w),
            }),
            Err((buf, e)) => Err((HostLease { core, buf, pending }, e)),
        }
    }

    /// Appends `bytes` after the owner's `len`. Beyond the slot it is refused and nothing changes.
    ///
    /// # Errors
    /// `TR_DESCRIPTOR_INVALID` when the bytes do not fit the slot.
    pub fn write(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
        let len = self.buf.len();
        let n = u64::try_from(bytes.len()).map_err(|_| TransportError::DescriptorInvalid)?;
        let (s, e, end) = self.core.range(len, n)?;
        self.core
            .window_mut()
            .get_mut(s..e)
            .ok_or(TransportError::DescriptorInvalid)?
            .copy_from_slice(bytes);
        self.core.hwm = self.core.hwm.max(end);
        self.pending = 0;
        self.buf
            .set_written(&issue(), end)
            .map_err(|_| TransportError::DescriptorInvalid)
    }

    /// Exactly `n` writable bytes after the owner's `len`, for a provider's `encode_into`; [`HostLease::commit`] then
    /// counts the bytes it wrote. Every byte of the region counts as written for the release's zeroing.
    ///
    /// # Errors
    /// `TR_DESCRIPTOR_INVALID` when `n` bytes do not fit the slot.
    pub fn spare(&mut self, n: u64) -> Result<&mut [u8], TransportError> {
        let len = self.buf.len();
        let (s, e, end) = self.core.range(len, n)?;
        self.core.hwm = self.core.hwm.max(end);
        self.pending = n;
        self.core
            .window_mut()
            .get_mut(s..e)
            .ok_or(TransportError::DescriptorInvalid)
    }

    /// Counts `n` bytes of the last [`HostLease::spare`] region as written.
    ///
    /// # Errors
    /// `TR_DESCRIPTOR_INVALID` when `n` exceeds the last spare region.
    pub fn commit(&mut self, n: u64) -> Result<(), TransportError> {
        if n > self.pending {
            return Err(TransportError::DescriptorInvalid);
        }
        let end = self
            .buf
            .len()
            .checked_add(n)
            .ok_or(TransportError::DescriptorInvalid)?;
        self.pending = 0;
        self.buf
            .set_written(&issue(), end)
            .map_err(|_| TransportError::DescriptorInvalid)
    }

    /// Releases the slot now (the same as dropping the lease).
    pub fn release(self) {}
}

impl Drop for LeaseCore {
    fn drop(&mut self) {
        // SEAM-09 INV-TR-05: clear before the slot can be relabelled: zero every byte this owner could have written
        let hwm = usize::try_from(self.hwm).unwrap_or(usize::MAX);
        let window = self.window_mut();
        let zero_to = hwm.min(window.len());
        if let Some(written) = window.get_mut(..zero_to) {
            written.fill(0);
        }
        let mem = self.mem.take();
        let mut ledger = self.pool.ledger();
        let i = self.index as usize;
        let Some(entry) = ledger.entries.get_mut(i) else {
            return;
        };
        // SEAM-09 INV-TR-31: only the current owner releases; a lease whose generation is no longer the slot's would
        // be stale, and is dropped, never applied (it cannot happen while leases are move-only and pool-minted)
        if entry.machine.owner_gen() != self.owner_gen {
            return;
        }
        let cleared = entry.machine.apply(Event::Release).is_ok()
            && entry.machine.apply(Event::Zeroed).is_ok();
        if cleared && mem.is_some() {
            entry.mem = mem;
            ledger.free.push(self.index);
            self.pool.in_use.fetch_sub(1, Ordering::Relaxed);
        }
        // otherwise the slot stays out of the free list: never re-granted unzeroed or in an unknown state
    }
}

#[cfg(test)]
mod tests;
