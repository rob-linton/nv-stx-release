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
//!   A [`Reuse::SameNamespace`] pool (the storage GET pool only; the operator's q46 ruling) skips that zeroing for a
//!   verified release and keeps the bytes for the next owner of the same tenant and namespace; a grant to any other
//!   owner zeroes them first, and a release that never verified zeroes as above. Every grant still relabels the slot
//!   (a new `owner_gen` and `OwnerScope`, INV-TR-31), and a reader sees only its own `len` bytes.
//! - **Exhaustion** refuses with `TR_BACKPRESSURE` and allocates nothing (SEAM-09 §6 L1152).
//! - **Read into the relay slot** (R-E K1, feature `relay-slots`; the SEAM-09 owner's ruling of 8 November 2026).
//!   [`HostPool::over_slots`] builds a pool whose memory is a session's relay slots (a sealed `SlotMemory`: the mapping
//!   and its `unsafe` stay in the transport, and this crate sees one slot's `&mut [u8]` at a time). The lb names the
//!   slot: [`HostPool::grant_slot`] leases it (the generation is still the ledger's), the read lands in it, the sealed
//!   verifier checks it there, and [`VerifiedLease::hand_off`] gives it to the lb unzeroed: the slot becomes
//!   `HandedOff`, which this pool never writes, clears or grants until the lb's next grant of it. That grant gives it
//!   back to the same namespace with its bytes, or to another owner only after `Clearing` -> `Zeroed` (INV-TR-05). A
//!   lease dropped or discarded before its hand-off zeroes as above. `grant_slot` and `hand_off` work on a heap pool too.
//!
//! A hand-off cannot be followed by a write: it consumes the lease.
//! ```compile_fail,E0382
//! fn after(v: nv_stx_kernel_buffers::VerifiedLease) {
//!     let _slot = v.hand_off();
//!     let _ = v.view();
//! }
//! ```
//!
//! The paired positive: the hand-off alone compiles.
//! ```
//! fn once(v: nv_stx_kernel_buffers::VerifiedLease) -> u32 {
//!     v.hand_off()
//! }
//! ```
//!
//! - **Exposed to a device** (S4.13 slice 4; SEAM-09 INV-TR-03, INV-TR-35). [`HostLease::expose`] turns a heap
//!   pool's lease into an [`ExposedSlot`] (`Owned` -> `Registered`): no CPU view, only the window's address for CP-015's
//!   `native_mem`, which registers it with the shim. The slot comes back only when the `ExposedSlot` drops, which CP-015
//!   lets happen only after the shim's last reference does (a reaped `QUIESCED` completion and a deregistration);
//!   then `Registered` -> `Owned` -> `Clearing`, the whole window is zeroed, and the slot is `Cleared` and free.
//! - **A refused release never zeroes or frees** (the same rules). When the ledger refuses a release (the slot is not
//!   the dropping owner's to release: a device may still reach it, or its state is unknown), its memory is neither
//!   written nor freed: it is held for the life of the process, the slot never leaves the ledger's hands again, and
//!   [`PoolStats::quarantined`] counts it.
//!
//! Host leases carry no `owner_tag` (that is `RegisteredBufferLease`'s, §3.6). `TransferBroker::submit`/`poll` are
//! CP-015's, later.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use nv_stx_buffer_seal::issue;
use nv_stx_transport::class::{NarrowError, OwnerScope, Raw, TypedBuf, Unverified, Verified};
use nv_stx_transport::error::TransportError;
#[cfg(feature = "relay-slots")]
use nv_stx_transport::local_ipc::relay::{SlotLend, SlotMemory};
use nv_stx_transport::mint::{MintError, mint};
use nv_stx_transport::registered::{self, Gauge, RegisteredPool, Registration};
use nv_stx_transport::state::{Event, Slot, SlotState};
use nv_stx_transport::verify::seal_record;
pub use nv_stx_transport::verify::{CheckRange, RecordCheck, RecordFacts, RecordRepr, VerifyError};
use nv_stx_types::context::RequestContext;
use nv_stx_types::generation::{ExecutionGeneration, OwnershipGeneration};
use nv_stx_types::id::{NamespaceId, TenantId};

/// What a pool does with a released slot's bytes (SEAM-09 INV-TR-05; the operator's q46 ruling "Allow
/// same-namespace", 8 November 2026).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reuse {
    /// Every release zeroes every byte its owner could have written. Every pool but the storage GET pool.
    WipeOnRelease,
    /// A release of a verified lease keeps its bytes for a next owner in the same tenant and namespace. Every other
    /// hand-over is zeroed before the next owner gets the slot: a grant to another namespace, and the release of a
    /// lease that never verified (a failed or short read, a cancel, an uncertain state). A reader still sees only the
    /// bytes its own owner wrote (`view` is bounded by `len`).
    SameNamespace,
}

/// The bytes a [`Reuse::SameNamespace`] release left in a free slot, and whose they are.
#[derive(Clone, Copy, Debug)]
struct Kept {
    tenant: TenantId,
    namespace: NamespaceId,
    /// Every kept byte ends below `dirty` (the released lease's high-water mark).
    dirty: u64,
}

/// Zeroes `[0, hwm)` of the `slot`-byte window at `offset` in `mem` (never past the window).
fn zero_window(mem: &mut [u8], offset: usize, slot: usize, hwm: u64) {
    let hwm = usize::try_from(hwm).unwrap_or(usize::MAX).min(slot);
    if let Some(written) = offset
        .checked_add(hwm)
        .and_then(|end| mem.get_mut(offset..end))
    {
        written.fill(0);
    }
}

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
    /// ([`HostPool::over_slots`]) The relay slots already back a pool: two ledgers over one session's slots could each
    /// grant the same slot to a different namespace.
    SlotsBound,
    /// ([`HostPool::over_slots`]) A relay slot is being read, written or lent in this process, so it cannot be zeroed
    /// before the pool takes it.
    SlotInUse,
}

/// The alignment a pool over relay slots reports: every slot starts at a multiple of its size (256 KiB or 1 MiB) from
/// a page-aligned mapping.
#[cfg(feature = "relay-slots")]
const RELAY_SLOT_ALIGN: usize = 4096;

/// Where a pool's slot memory lives.
#[derive(Debug)]
enum Backing {
    /// One heap block per slot, held in its ledger entry while the slot is free.
    Heap,
    /// A session's relay slots (R-E K1), each lent to its lease for the lease's life.
    #[cfg(feature = "relay-slots")]
    Relay(SlotMemory),
}

impl Backing {
    fn is_relay(&self) -> bool {
        match self {
            Self::Heap => false,
            #[cfg(feature = "relay-slots")]
            Self::Relay(_) => true,
        }
    }
}

/// A leased slot's memory: its heap block, or its relay slot's lend.
enum SlotMem {
    Heap(Box<[u8]>),
    #[cfg(feature = "relay-slots")]
    Relay(SlotLend),
}

impl SlotMem {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Heap(b) => b,
            #[cfg(feature = "relay-slots")]
            Self::Relay(l) => l,
        }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Heap(b) => b,
            #[cfg(feature = "relay-slots")]
            Self::Relay(l) => l,
        }
    }

    /// Gives the memory back to a free (or handed-off) slot's entry: the heap block is kept there; a relay lend ends,
    /// so the slot's turn is free (or the peer's, after [`SlotMem::hand_off`]).
    fn put_back(self, entry: &mut Entry) {
        match self {
            Self::Heap(b) => entry.mem = Some(b),
            #[cfg(feature = "relay-slots")]
            Self::Relay(l) => drop(l),
        }
    }

    /// Holds the memory for the life of the process, unwritten (SEAM-09 INV-TR-35): a heap block is leaked, never
    /// freed; a relay lend never ends, so the relay slot stays lent and this process never writes, clears or lends it
    /// again.
    fn hold_forever(self) {
        match self {
            Self::Heap(b) => {
                Box::leak(b);
            }
            #[cfg(feature = "relay-slots")]
            Self::Relay(l) => {
                let _held = std::mem::ManuallyDrop::new(l);
            }
        }
    }

    /// As [`SlotMem::put_back`], for a slot handed off to the peer: a relay lend ends as the peer's (this process can
    /// no longer read, write or clear the slot through the pool), never zeroed.
    fn hand_off(self, entry: &mut Entry) {
        match self {
            Self::Heap(b) => entry.mem = Some(b),
            #[cfg(feature = "relay-slots")]
            Self::Relay(l) => l.hand_off(),
        }
    }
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
    /// Slots whose release the ledger refused: held, never zeroed, freed or granted again (SEAM-09 INV-TR-35).
    pub quarantined: u64,
}

/// One slot of the ledger: its state machine, its memory while no lease holds it, and where its aligned window starts.
struct Entry {
    machine: Slot,
    /// A heap pool's block while no lease holds it (always `None` in a pool over relay slots).
    mem: Option<Box<[u8]>>,
    /// The window's first byte inside `mem`, computed once at construction (the heap block never moves).
    offset: usize,
    /// The bytes a [`Reuse::SameNamespace`] release kept, or a `HandedOff` slot holds, if any; `None` means the
    /// window is zero.
    kept: Option<Kept>,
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
            .field("kept_bytes", &self.kept.map(|k| k.dirty))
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
    reuse: Reuse,
    backing: Backing,
    ledger: Mutex<Ledger>,
    in_use: AtomicU64,
    grants: AtomicU64,
    refusals: AtomicU64,
    stale_refused: AtomicU64,
    quarantined: AtomicU64,
    /// A heap pool's slot bytes in `nvstx_transport_registered_bytes{pool="host"}` until the pool's last handle or
    /// lease drops (SEAM-09 §3.17); `None` over relay slots, whose `RelayPool` counts them.
    registered: Option<Registration>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // SEAM-09 INV-TR-35: a quarantined slot's block is held for the life of the process, so it is never retired
        let held = self
            .quarantined
            .load(Ordering::Relaxed)
            .saturating_mul(self.cfg.slot_bytes);
        if let Some(r) = &mut self.registered {
            r.hold(held);
        }
    }
}

impl Inner {
    /// The ledger, also after a panic elsewhere poisoned the lock: the ledger's own updates are not interrupted by a
    /// panic, so its state stays consistent, and a release must never be skipped.
    fn ledger(&self) -> MutexGuard<'_, Ledger> {
        self.ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Slot `index`'s memory for a new lease: a heap pool's block, taken out of its entry; a relay slot, lent (under the
    /// ledger lock, which the caller holds). `None` when it is not there (a heap block always is for a grantable slot;
    /// a relay slot is not while this process reads or writes it outside the ledger).
    #[cfg_attr(
        not(feature = "relay-slots"),
        expect(unused_variables, reason = "only a relay slot is lent by index")
    )]
    fn take_mem(&self, entry: &mut Entry, index: u32) -> Option<SlotMem> {
        match &self.backing {
            Backing::Heap => entry.mem.take().map(SlotMem::Heap),
            #[cfg(feature = "relay-slots")]
            Backing::Relay(slots) => slots.lend(&issue(), index).map(SlotMem::Relay),
        }
    }
}

/// A fixed pool of aligned host-memory slots (one per service instance and purpose).
#[derive(Clone, Debug)]
pub struct HostPool {
    inner: Arc<Inner>,
}

impl HostPool {
    /// Builds the pool and allocates all of its memory, once. Every release zeroes ([`Reuse::WipeOnRelease`]).
    ///
    /// # Errors
    /// [`PoolConfigError`] when the configuration is refused.
    pub fn new(cfg: PoolConfig) -> Result<Self, PoolConfigError> {
        Self::with_reuse(cfg, Reuse::WipeOnRelease)
    }

    /// Builds the pool with the release rule `reuse`, and allocates all of its memory, once.
    ///
    /// # Errors
    /// [`PoolConfigError`] when the configuration is refused.
    pub fn with_reuse(cfg: PoolConfig, reuse: Reuse) -> Result<Self, PoolConfigError> {
        Self::with_reuse_in(cfg, reuse, &registered::PROCESS)
    }

    fn with_reuse_in(
        cfg: PoolConfig,
        reuse: Reuse,
        gauge: &'static Gauge,
    ) -> Result<Self, PoolConfigError> {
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
                kept: None,
            });
        }
        Ok(Self {
            inner: Arc::new(Inner {
                cfg,
                reuse,
                backing: Backing::Heap,
                ledger: Mutex::new(Ledger { entries, free }),
                in_use: AtomicU64::new(0),
                grants: AtomicU64::new(0),
                refusals: AtomicU64::new(0),
                stale_refused: AtomicU64::new(0),
                quarantined: AtomicU64::new(0),
                registered: Some(Registration::new(
                    gauge,
                    RegisteredPool::Host,
                    u64::from(cfg.slots).saturating_mul(cfg.slot_bytes),
                )),
            }),
        })
    }

    /// A pool whose memory is a session's relay slots (R-E K1, read into the slot; the SEAM-09 owner's ruling of 8
    /// November 2026): one ledger entry per slot, the slot count and size taken from `mem`. Its leases hold their relay
    /// slot itself, so a read lands in the slot and the sealed verifier checks the slot's bytes; a verified lease is
    /// then handed to the lb with [`VerifiedLease::hand_off`]. The lb picks the slots: leases come only from
    /// [`HostPool::grant_slot`], and [`HostPool::grant`] is refused. Every slot is zeroed once here, so no grant sees
    /// bytes written before the pool existed. One pool per session's slots.
    ///
    /// # Errors
    /// [`PoolConfigError::SlotsBound`] when the slots already back a pool; [`PoolConfigError::SlotInUse`] when a slot
    /// is being read or written in this process; the shape's own refusals.
    #[cfg(feature = "relay-slots")]
    pub fn over_slots(mem: SlotMemory, reuse: Reuse) -> Result<HostPool, PoolConfigError> {
        let cfg = PoolConfig {
            slots: u32::try_from(mem.slots()).map_err(|_| PoolConfigError::TooManySlots)?,
            slot_bytes: u64::try_from(mem.slot_size()).map_err(|_| PoolConfigError::Overflow)?,
            align: RELAY_SLOT_ALIGN,
        };
        cfg.check()?;
        // SEAM-09 INV-TR-05: one ledger per session's slots, so no slot is ever granted by two ledgers to two owners
        if !mem.claim(&issue()) {
            return Err(PoolConfigError::SlotsBound);
        }
        let n = usize::try_from(cfg.slots).map_err(|_| PoolConfigError::TooManySlots)?;
        let mut entries = Vec::with_capacity(n);
        let mut free = Vec::with_capacity(n);
        for i in 0..cfg.slots {
            // SEAM-09 INV-TR-05: a slot the ledger has no owner record of (Entry::kept None) must read zero
            let mut lend = mem.lend(&issue(), i).ok_or(PoolConfigError::SlotInUse)?;
            lend.fill(0);
            drop(lend);
            entries.push(Entry {
                machine: Slot::new(),
                mem: None,
                offset: 0,
                kept: None,
            });
        }
        for i in (0..cfg.slots).rev() {
            free.push(i);
        }
        Ok(Self {
            inner: Arc::new(Inner {
                cfg,
                reuse,
                backing: Backing::Relay(mem),
                ledger: Mutex::new(Ledger { entries, free }),
                in_use: AtomicU64::new(0),
                grants: AtomicU64::new(0),
                refusals: AtomicU64::new(0),
                stale_refused: AtomicU64::new(0),
                quarantined: AtomicU64::new(0),
                registered: None,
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
            quarantined: self.inner.quarantined.load(Ordering::Relaxed),
        }
    }

    /// Leases a slot to the request `ctx` names, for execution generation `execution_gen`. The tenant, namespace and
    /// request come from the kernel-minted context; the ownership generation is the slot's next.
    ///
    /// # Errors
    /// `TR_BACKPRESSURE` when every slot is leased (nothing is allocated to escape); `TR_DESCRIPTOR_INVALID` in a pool
    /// over relay slots, whose slots only the lb's grant names ([`HostPool::grant_slot`]).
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

    /// Leases slot `index`, the slot the lb's window grant names, to the request `ctx` names, for execution generation
    /// `execution_gen` (R-E K1; the SEAM-09 owner's ruling of 8 November 2026). The index is only a request: the scope
    /// comes from the kernel-minted context and the ownership generation is the slot's next, as for
    /// [`HostPool::grant`]. The slot must be free, or handed off ([`VerifiedLease::hand_off`]) and now granted again by
    /// the lb: to the namespace that handed it off it comes back with its bytes (in a [`Reuse::SameNamespace`] pool;
    /// a reader still sees only its own `len`), and to any other owner only after it is zeroed (`Clearing`, `Zeroed`).
    ///
    /// # Errors
    /// `TR_DESCRIPTOR_INVALID` for an index outside the pool; `TR_STALE_GENERATION` for a slot that is neither free nor
    /// handed off (a live lease holds it: the grant is out of turn) or that was retired; `TR_BACKPRESSURE` when its
    /// memory is busy in this process or its generations are exhausted.
    pub fn grant_slot(
        &self,
        index: u32,
        ctx: &RequestContext,
        execution_gen: ExecutionGeneration,
    ) -> Result<HostLease, TransportError> {
        // SEAM-09 INV-TR-01: the owner scope is taken whole from the kernel-minted context, as in `grant`
        let scope = ctx.scope();
        self.grant_slot_scope(
            index,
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
        if self.inner.backing.is_relay() {
            // the lb picks a relay slot (its window grant); storage never takes one it was not granted
            return Err(TransportError::DescriptorInvalid);
        }
        let mut ledger = self.inner.ledger();
        let Some(index) = ledger.free.pop() else {
            // SEAM-09 INV-TR-27: a full pool refuses the new stream; it never allocates or registers to escape
            self.inner.refusals.fetch_add(1, Ordering::Relaxed);
            return Err(TransportError::Backpressure);
        };
        self.lease(ledger, index, scope_for, presented)
    }

    /// [`HostPool::grant_slot`]'s path, with `presented` as in [`HostPool::grant_scope`].
    fn grant_slot_scope(
        &self,
        index: u32,
        scope_for: impl FnOnce(OwnershipGeneration) -> OwnerScope,
        presented: Option<u64>,
    ) -> Result<HostLease, TransportError> {
        let mut ledger = self.inner.ledger();
        let Some(entry) = usize::try_from(index)
            .ok()
            .and_then(|i| ledger.entries.get(i))
        else {
            return Err(TransportError::DescriptorInvalid);
        };
        let state = entry.machine.state();
        let free_at = ledger.free.iter().position(|f| *f == index);
        match (state, free_at) {
            (SlotState::Cleared, Some(at)) => {
                ledger.free.remove(at);
            }
            (SlotState::HandedOff, _) => {}
            _ => {
                // SEAM-09 INV-TR-31: a grant of a slot a live owner still holds (or a retired one) is out of turn: it
                // never takes the slot from its owner
                self.inner.stale_refused.fetch_add(1, Ordering::Relaxed);
                return Err(TransportError::StaleGeneration);
            }
        }
        self.lease(ledger, index, scope_for, presented)
    }

    /// Mints slot `index` (taken off the free list, or `HandedOff`) for the scope `scope_for` builds, under `ledger`.
    /// A refusal leaves a free slot free and a handed-off slot handed off, except where noted.
    fn lease(
        &self,
        mut ledger: MutexGuard<'_, Ledger>,
        index: u32,
        scope_for: impl FnOnce(OwnershipGeneration) -> OwnerScope,
        presented: Option<u64>,
    ) -> Result<HostLease, TransportError> {
        let i = index as usize;
        let handed_off = ledger.entries[i].machine.state() == SlotState::HandedOff;
        let next = ledger.entries[i].machine.owner_gen().checked_add(1);
        let generation = presented.or(next).and_then(OwnershipGeneration::new);
        let Some(owner_gen) = generation else {
            // generations exhausted (or none presented): the slot is retired, never relabelled
            return Err(TransportError::Backpressure);
        };
        let scope = scope_for(owner_gen);
        let capacity = self.inner.cfg.slot_bytes;
        let slot = usize::try_from(capacity).unwrap_or(0);
        let Some(mut mem) = self.inner.take_mem(&mut ledger.entries[i], index) else {
            // a heap slot always holds its block; a relay slot is busy in this process outside the ledger: refuse
            // rather than hand out a slot without its memory
            if !handed_off {
                ledger.free.push(index);
            }
            self.inner.refusals.fetch_add(1, Ordering::Relaxed);
            return Err(TransportError::Backpressure);
        };
        if handed_off {
            let entry = &mut ledger.entries[i];
            let same = self.inner.reuse == Reuse::SameNamespace
                && entry
                    .kept
                    .is_some_and(|k| k.tenant == scope.tenant && k.namespace == scope.namespace);
            // SEAM-09 INV-TR-05: the lb's regrant brings a handed-off slot back unzeroed only to the namespace that
            // handed it off; for any other owner it passes Clearing -> Zeroed here, before the Allocate below
            let back = if same {
                entry.machine.apply(Event::HandBack).is_ok()
            } else {
                let dirty = entry.kept.take().map_or(capacity, |k| k.dirty);
                let reclaimed = entry.machine.apply(Event::Reclaim).is_ok();
                zero_window(mem.bytes_mut(), entry.offset, slot, dirty);
                reclaimed && entry.machine.apply(Event::Zeroed).is_ok()
            };
            if !back {
                // cannot happen (the state was HandedOff, then Clearing); the slot stays out of every grant
                mem.put_back(entry);
                return Err(TransportError::StaleGeneration);
            }
        }
        // SEAM-09 INV-TR-05: only a Cleared slot is minted, and mint applies Allocate itself, so a reused slot has been
        // released and zeroed (or handed back to its own namespace) before this owner gets it
        match mint::<Raw>(
            &issue(),
            &mut ledger.entries[i].machine,
            index,
            capacity,
            scope,
            0,
        ) {
            Ok(buf) => {
                let offset = ledger.entries[i].offset;
                let kept = ledger.entries[i].kept.take();
                drop(ledger);
                let (tenant, namespace) = (buf.scope().tenant, buf.scope().namespace);
                // SEAM-09 INV-TR-05: kept bytes pass on only within their own tenant and namespace (q46); any other
                // owner gets them zeroed here, before the lease exists. The next owner inherits the kept bound as its
                // own high-water mark, so a release it does not verify zeroes them too
                let inherited = match kept {
                    Some(k) if k.tenant == tenant && k.namespace == namespace => k.dirty,
                    Some(k) => {
                        zero_window(mem.bytes_mut(), offset, slot, k.dirty);
                        0
                    }
                    None => 0,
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
                        hwm: inherited,
                        tenant,
                        namespace,
                        verified: false,
                        handed_off: false,
                        exposed: false,
                    },
                    buf,
                    pending: 0,
                })
            }
            Err(e) => {
                // a refusal changes nothing more: the slot is Cleared (a handed-off one was handed back or zeroed
                // above) and goes back on the free list, with its memory
                mem.put_back(&mut ledger.entries[i]);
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
    mem: Option<SlotMem>,
    offset: usize,
    /// Every byte this owner could have written, or inherited from a same-namespace owner, ends below `hwm` (`write`
    /// and `spare` raise it).
    hwm: u64,
    /// The owner's tenant and namespace, for a [`Reuse::SameNamespace`] release.
    tenant: TenantId,
    namespace: NamespaceId,
    /// Set once the sealed verifier accepted the slot's bytes; only such a release may keep them.
    verified: bool,
    /// Set by [`VerifiedLease::hand_off`]: the drop hands the slot to the peer (`HandedOff`) instead of releasing it.
    handed_off: bool,
    /// Set by [`HostLease::expose`]: the slot is `Registered`, and the drop first ends the registration
    /// (`InvalidateConfirmed`).
    exposed: bool,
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
/// (INV-TR-13). Dropping it releases the slot as a [`HostLease`] does, except that a [`Reuse::SameNamespace`] pool keeps
/// its bytes for the next owner of the same namespace.
pub struct VerifiedLease {
    core: LeaseCore,
    buf: TypedBuf<Raw, Verified>,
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
        let Self { core, buf } = self;
        match buf.narrow(start, len) {
            Ok(buf) => Ok(Self { core, buf }),
            Err((buf, e)) => Err((Self { core, buf }, e)),
        }
    }

    /// Releases the slot now (the same as dropping the lease).
    pub fn release(self) {}

    /// Releases the slot and zeroes it, whatever the pool's [`Reuse`]: for a lease whose bytes verified but whose
    /// record then failed a further check (a failed state: SEAM-09 INV-TR-05, the q46 ruling).
    pub fn discard(mut self) {
        self.core.verified = false;
    }

    /// Hands the slot, with its verified bytes, to the peer that reads it (R-E K1: storage to the lb, whose window post
    /// names this slot) and returns the slot index. The lease is consumed, so no reference to the slot outlives it.
    /// The bytes are never zeroed here; the slot becomes `HandedOff`, the lb's: this pool neither writes, clears nor
    /// grants it until the lb grants it again ([`HostPool::grant_slot`]). In a pool over relay slots this process can
    /// no longer write or clear the slot through the relay pool either.
    pub fn hand_off(self) -> u32 {
        // the verified buffer goes with the lease: nothing that names the slot outlives the hand-off
        let Self { mut core, buf: _ } = self;
        // SEAM-09 INV-TR-05: :345 ownership handoff (XO ruling 8 Nov): the drop below hands the slot off instead of
        // releasing (and zeroing) it
        core.handed_off = true;
        let index = core.index;
        drop(core);
        index
    }
}

impl LeaseCore {
    fn window(&self) -> &[u8] {
        let mem = self.mem.as_ref().map_or(&[][..], SlotMem::bytes);
        let len = usize::try_from(self.pool.cfg.slot_bytes).unwrap_or(0);
        self.offset
            .checked_add(len)
            .and_then(|end| mem.get(self.offset..end))
            .unwrap_or(&[])
    }

    fn window_mut(&mut self) -> &mut [u8] {
        let len = usize::try_from(self.pool.cfg.slot_bytes).unwrap_or(0);
        let offset = self.offset;
        let Some(mem) = self.mem.as_mut().map(SlotMem::bytes_mut) else {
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
        let HostLease {
            mut core,
            buf,
            pending,
        } = self;
        // SEAM-09 INV-TR-45: the kernel lease verifies its own slot bytes through the sealed verifier
        match seal_record(&issue(), buf, core.window(), header, check) {
            Ok(buf) => {
                core.verified = true;
                Ok(VerifiedLease { core, buf })
            }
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

    /// Exposes the slot to a device (S4.13 slice 4): `Owned` -> `Registered`, and the lease becomes an
    /// [`ExposedSlot`], which gives no CPU view, only the window's address for registration. The device may write any
    /// byte of the window, so the release that ends the exposure zeroes all of it.
    ///
    /// # Errors
    /// `TR_DESCRIPTOR_INVALID` in a pool over relay slots (heap pools only in this slice); `TR_STALE_GENERATION` when
    /// the ledger refuses the transition. The lease comes back unchanged with either.
    #[allow(
        clippy::result_large_err,
        reason = "a refusal hands the lease back by value, so its holder keeps the slot; boxing it would allocate on \
                  the no-allocation data path"
    )]
    pub fn expose(self) -> Result<ExposedSlot, (HostLease, TransportError)> {
        if self.core.pool.backing.is_relay() {
            return Err((self, TransportError::DescriptorInvalid));
        }
        let exposed = {
            let mut ledger = self.core.pool.ledger();
            // SEAM-09 INV-TR-31: only the current owner exposes its slot
            ledger
                .entries
                .get_mut(self.core.index as usize)
                .filter(|e| e.machine.owner_gen() == self.core.owner_gen)
                .is_some_and(|e| e.machine.apply(Event::Expose).is_ok())
        };
        if !exposed {
            return Err((self, TransportError::StaleGeneration));
        }
        let HostLease { mut core, buf, .. } = self;
        core.exposed = true;
        // SEAM-09 INV-TR-05: a device may write anywhere in the window, so the release zeroes all of it
        core.hwm = core.pool.cfg.slot_bytes;
        Ok(ExposedSlot { core, _buf: buf })
    }
}

/// A heap slot exposed to a device (S4.13 slice 4; SEAM-09 INV-TR-03): `Registered` in the ledger, with no CPU view.
/// Its window's memory never moves and stays allocated while this lives. Dropping it ends the exposure
/// (`InvalidateConfirmed`), zeroes the whole window and frees the slot; its holder (CP-015's `native_mem`) drops it only
/// after the device's last reference is gone.
pub struct ExposedSlot {
    core: LeaseCore,
    /// The minted buffer, kept with the slot (its scope and generation) and never read here.
    _buf: TypedBuf<Raw, Unverified>,
}

impl std::fmt::Debug for ExposedSlot {
    // never the bytes: only the ledger facts
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExposedSlot")
            .field("index", &self.core.index)
            .field("owner_gen", &self.core.owner_gen)
            .finish_non_exhaustive()
    }
}

impl ExposedSlot {
    /// The slot index (diagnostics).
    pub fn index(&self) -> u32 {
        self.core.index
    }

    /// The window's length in bytes (the pool's `slot_bytes`).
    pub fn len(&self) -> usize {
        // from the pool's shape, never a slice over the window (a device may be writing it); it fit `usize` when
        // the pool was built
        usize::try_from(self.core.pool.cfg.slot_bytes).unwrap_or(usize::MAX)
    }

    /// Whether the window is empty (never, for a slot of a built pool).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The window's address, for the device registration: the pool's `align`-aligned window inside the slot's heap
    /// block, which never moves while this `ExposedSlot` lives. Taken through `&mut self`, so the pointer derives from
    /// the unique borrow; the holder takes it once, where the slot will stay, and accesses the bytes only through it.
    pub fn device_window(&mut self) -> std::ptr::NonNull<[u8]> {
        std::ptr::NonNull::from(self.core.window_mut())
    }
}

impl nv_stx_transport::device::DeviceWindow for ExposedSlot {
    fn window(&mut self) -> std::ptr::NonNull<[u8]> {
        self.device_window()
    }

    // the trait's seal (nv-stx-transport `device`): never called, it takes and keeps nothing
    fn sealed(&self, _seal: &nv_stx_buffer_seal::BufferSeal) {}
}

impl LeaseCore {
    /// The hand-off half of the drop ([`VerifiedLease::hand_off`]): the current owner's slot goes `Owned` ->
    /// `HandedOff`, keeps its bytes (recorded as this owner's, up to `hwm`, for the regrant to judge) and leaves the free
    /// list. `false`, with `mem` untouched, when the ledger refuses it (then the drop releases the slot as usual).
    fn hand_off_slot(&self, mem: &mut Option<SlotMem>) -> bool {
        let mut ledger = self.pool.ledger();
        let Some(entry) = ledger.entries.get_mut(self.index as usize) else {
            return false;
        };
        // SEAM-09 INV-TR-05: :345 ownership handoff (XO ruling 8 Nov): only the current, verified owner hands its
        // slot off, and the hand-off never zeroes
        if !self.verified
            || entry.machine.owner_gen() != self.owner_gen
            || entry.machine.apply(Event::HandOff).is_err()
        {
            return false;
        }
        entry.kept = Some(Kept {
            tenant: self.tenant,
            namespace: self.namespace,
            dirty: self.hwm,
        });
        if let Some(m) = mem.take() {
            m.hand_off(entry);
        }
        self.pool.in_use.fetch_sub(1, Ordering::Relaxed);
        true
    }
}

impl Drop for LeaseCore {
    fn drop(&mut self) {
        let mut mem = self.mem.take();
        if self.handed_off && self.hand_off_slot(&mut mem) {
            return;
        }
        // SEAM-09 INV-TR-05: (q46, "Allow same-namespace") a verified release from a SameNamespace pool keeps its bytes
        // for the next owner of the same tenant and namespace; the grant zeroes them for any other owner. Every other
        // release (any WipeOnRelease pool, a lease that never verified: a failed or short read, a cancel, an uncertain
        // state, an exposed slot) zeroes every byte this owner could have written or inherited before the slot can be
        // relabelled
        let keep = self.pool.reuse == Reuse::SameNamespace && self.verified && !self.exposed;
        let slot = usize::try_from(self.pool.cfg.slot_bytes).unwrap_or(0);
        let (offset, hwm) = (self.offset, self.hwm);
        let i = self.index as usize;
        // The release is decided first, under the ledger: Owned -> Clearing (an exposed slot: Registered -> Owned
        // first, the device's registration having ended). SEAM-09 INV-TR-31: only the current owner releases; a lease
        // whose generation is no longer the slot's would be stale (it cannot happen while leases are move-only and
        // pool-minted)
        let released = {
            let mut ledger = self.pool.ledger();
            ledger
                .entries
                .get_mut(i)
                .filter(|e| e.machine.owner_gen() == self.owner_gen)
                .is_some_and(|e| {
                    (!self.exposed || e.machine.apply(Event::InvalidateConfirmed).is_ok())
                        && e.machine.apply(Event::Release).is_ok()
                })
        };
        let Some(mut m) = mem else {
            return;
        };
        if !released {
            // SEAM-09 INV-TR-03: (with INV-TR-35) the ledger refused the release: a device may still reach this memory,
            // or its state is unknown. It is neither zeroed nor freed, and the slot stays out of every grant for the life
            // of the process (S4.13 slice 4: the old drop zeroed it and freed the block here)
            m.hold_forever();
            self.pool.quarantined.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Clearing: the slot is out of every grant while it is zeroed, outside the ledger lock
        if !keep {
            zero_window(m.bytes_mut(), offset, slot, hwm);
        }
        let mut ledger = self.pool.ledger();
        if let Some(entry) = ledger.entries.get_mut(i)
            && entry.machine.apply(Event::Zeroed).is_ok()
        {
            // a relay lend ends here, under the ledger lock, so the slot is lendable again before it is free
            m.put_back(entry);
            entry.kept = keep.then_some(Kept {
                tenant: self.tenant,
                namespace: self.namespace,
                dirty: hwm,
            });
            ledger.free.push(self.index);
            self.pool.in_use.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        drop(ledger);
        // cannot happen (Clearing -> Zeroed is always allowed): the slot stays out of every grant, its kept bytes
        // zeroed, its memory held
        if keep {
            zero_window(m.bytes_mut(), offset, slot, hwm);
        }
        m.hold_forever();
        self.pool.quarantined.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests;
