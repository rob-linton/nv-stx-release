//! D36 D9-2a: SEAM-09 §3.9 windows into kernel `HostPool` leases (plan
//! `PLANS/implementation/notes/D36-D9-2-windows-to-leases-plan.md`).
//!
//! - **Pools, once.** [`LeasePools`] holds the worker's ingress (PUT) and egress (GET) pools, each `depth` slots of one
//!   window, allocated when the worker starts and never per object, stream or window (SEAM-09 INV-TR-27; MVP §18
//!   L1229). The worker's lease memory is Σ depth × (window + align − 1): each slot over-allocates `align − 1` bytes
//!   for its aligned window (≈ 16.06 MiB per direction at the defaults).
//! - **No allocation per window.** Granting, receiving and releasing a window allocate nothing, for every credit count
//!   the ingress accepts (the transport's `GrantLedger` keeps its outstanding windows in a ring allocated once).
//! - **A credit is a lease.** [`Ingress::grant_window`] checks that a credit is free (a refused credit takes no slot),
//!   then leases a slot, and only then grants the window (§3.9: the
//!   receiver owns the destination memory and grants windows), so every granted window has a landing slot and the
//!   stream's outstanding credits never exceed what the pool holds for it. A full pool refuses with
//!   `TR_BACKPRESSURE`, allocates nothing and grants nothing: no credit is outstanding, so the sender's
//!   `window_stall_ms` bound applies (§6), and the stream is not aborted.
//! - **Receive into the lease.** [`Ingress::recv_window`] reads the posted window straight into its parked lease (the
//!   channel checks stream, generation, class, sequence, offset and CRC), hands the lease's bytes to the
//!   [`WindowSink`], and only then releases the lease (zeroed by the kernel) and the credit. The bytes stay
//!   `Unverified` until the permit match (SEAM-09 §3.4; D9-3).
//! - **Errors stay typed.** `TR_*` has no SEAM-20 fragment yet, so [`WindowError`] carries each source error unchanged
//!   and nothing here converts it into an `NvStxError` (plan §4 item 4, OQ-4).
//!
//! The GET egress (verified chunk leases to the TL-01 sender) is D9-2b: it needs a `Verified` lease, which only a
//! sealed record verifier may mint (SEAM-09 §3.4) and which X5-c brings (plan OQ-1). The egress pool is built here so
//! the worker's lease budget is whole from the start.

use std::io::Read;
use std::sync::Arc;

use nv_stx_errors::NvStxError;
use nv_stx_kernel::resources::buffers::{HostLease, HostPool, PoolConfig, PoolConfigError};
use nv_stx_transport::error::TransportError;
use nv_stx_transport::local_ipc::channel::{
    ChannelError, Reader, Received, StreamBinding, WindowCrc,
};
use nv_stx_transport::window::{CreditError, GrantLedger, MAX_WINDOW, MIN_WINDOW};
use nv_stx_types::context::RequestContext;
use nv_stx_types::generation::ExecutionGeneration;

#[cfg(test)]
mod tests;

/// [PROPOSED] default window per direction, 1 MiB (plan OQ-2, agreed by the D9 owner): a constant here until SEAM-21
/// (the budget type) and SEAM-19 (the preset value) own it; not a measured value.
pub(crate) const DEFAULT_WINDOW: u32 = 1 << 20;
/// [PROPOSED] default slots per direction, 16 (plan OQ-2; same future owners). Ingress plus egress: ≈ 32 MiB. A stream's
/// credits never exceed the pool's depth ([`ConfigError::CreditsOverDepth`]); at SEAM-09 §3.9's default of 8 credits
/// per stream, depth 16 holds two full-rate PUT streams per worker, and D9-4's admission refuses a stream it cannot
/// grant a first window (SEAM-09 §6).
pub(crate) const DEFAULT_DEPTH: u32 = 16;
/// Every slot starts on a page boundary.
const SLOT_ALIGN: usize = 4096;

/// One direction's lease budget: `depth` slots of `window` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WindowBudget {
    /// Bytes per window, in `[MIN_WINDOW, MAX_WINDOW]`.
    pub(crate) window: u32,
    /// Slots, at least one.
    pub(crate) depth: u32,
}

impl Default for WindowBudget {
    fn default() -> Self {
        Self {
            window: DEFAULT_WINDOW,
            depth: DEFAULT_DEPTH,
        }
    }
}

/// Why a pool or a stream could not be set up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfigError {
    /// The window is outside `[MIN_WINDOW, MAX_WINDOW]`.
    WindowOutOfRange { window: u32 },
    /// A budget with no slot.
    ZeroDepth,
    /// The kernel refused the pool's shape.
    Pool(PoolConfigError),
    /// The channel binding names another execution than the one the leases are scoped to.
    ExecutionMismatch { binding: u64, leases: u64 },
    /// The binding's window is larger than a slot.
    WindowOverSlot { window: u32, slot_bytes: u64 },
    /// More credits than the pool has slots: they could never be backed by leases, and they would size the stream's
    /// parked array beyond what the pool can hold.
    CreditsOverDepth { credits: u16, depth: u32 },
    /// A reader made for another stream or execution than this ingress's binding.
    ReaderMismatch,
}

/// Why a window could not be granted or received. Each variant carries its source error unchanged (plan §4 item 4).
#[derive(Debug)]
pub(crate) enum WindowError {
    Config(ConfigError),
    /// From the kernel broker: `Backpressure` is `TR_BACKPRESSURE`; `StreamTerminated` after an abort.
    Transport(TransportError),
    Channel(ChannelError),
    Credit(CreditError),
    Sink(NvStxError),
}

/// The worker's ingress and egress lease pools, built once.
#[derive(Clone, Debug)]
pub(crate) struct LeasePools {
    pub(crate) ingress: HostPool,
    pub(crate) egress: HostPool,
}

impl LeasePools {
    /// Builds both pools and allocates all of their memory now.
    ///
    /// # Errors
    /// [`ConfigError`] for a window out of range, a zero depth or a shape the kernel refuses.
    pub(crate) fn new(ingress: WindowBudget, egress: WindowBudget) -> Result<Self, ConfigError> {
        Ok(Self {
            ingress: pool(ingress)?,
            egress: pool(egress)?,
        })
    }
}

fn pool(b: WindowBudget) -> Result<HostPool, ConfigError> {
    if !(MIN_WINDOW..=MAX_WINDOW).contains(&b.window) {
        return Err(ConfigError::WindowOutOfRange { window: b.window });
    }
    if b.depth == 0 {
        return Err(ConfigError::ZeroDepth);
    }
    HostPool::new(PoolConfig {
        slots: b.depth,
        slot_bytes: u64::from(b.window),
        align: SLOT_ALIGN,
    })
    .map_err(ConfigError::Pool)
}

/// Where a received window goes: the PUT engine (its session's `write`, after X5-b2). It reads the window's bytes during
/// the call and keeps no reference to them; the lease is released when it returns.
pub(crate) trait WindowSink {
    /// Takes one window, in stream order.
    ///
    /// # Errors
    /// The engine's refusal, which aborts the stream.
    fn write(&mut self, window: &[u8]) -> Result<(), NvStxError>;
}

/// The channel reader of one ingress stream. Only [`Ingress::reader`] makes one, from the ingress's own binding, and
/// [`Ingress::recv_window`] refuses a reader bound to another stream or execution, so the bytes that land in this
/// stream's scoped leases are this stream's (SEAM-09 INV-TR-28).
pub(crate) struct IngressReader<'c, R: Read> {
    inner: Reader<'c, R>,
    stream_id: u64,
    execution_gen: u64,
}

/// The receiving end of one PUT stream: its credit ledger and the leases parked behind its granted windows.
pub(crate) struct Ingress {
    ctx: Arc<RequestContext>,
    exec_gen: ExecutionGeneration,
    binding: StreamBinding,
    pool: HostPool,
    window: u32,
    ledger: GrantLedger,
    /// One place per credit, indexed by `seq % credits`: the outstanding windows are `credits` consecutive sequence
    /// numbers at most, so no two share a place. Sized at construction, never grown.
    parked: Box<[Option<(u32, HostLease)>]>,
    /// The next window the channel delivers (the reader's own sequence starts at 0 and steps by one).
    next_recv: u32,
    aborted: bool,
}

impl std::fmt::Debug for Ingress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ingress")
            .field("window", &self.window)
            .field("outstanding", &self.ledger.outstanding())
            .field("next_recv", &self.next_recv)
            .field("aborted", &self.aborted)
            .finish_non_exhaustive()
    }
}

impl Ingress {
    /// A PUT stream's ingress. `ctx` is the admitted `Dispatch`'s kernel-minted context; `exec_gen` is the execution
    /// generation (minted at `Accepted` from D9-4) and must equal the channel binding's.
    ///
    /// # Errors
    /// [`ConfigError`] when the binding names another execution or a window larger than a slot, and the credit
    /// ledger's own refusal of the window or credit count.
    pub(crate) fn new(
        pools: &LeasePools,
        ctx: Arc<RequestContext>,
        exec_gen: ExecutionGeneration,
        binding: StreamBinding,
        credits: u16,
    ) -> Result<Self, WindowError> {
        // SEAM-09 INV-TR-01: one owner scope per lease, and the channel's execution is the leases' execution
        if binding.execution_gen != exec_gen.get() {
            return Err(WindowError::Config(ConfigError::ExecutionMismatch {
                binding: binding.execution_gen,
                leases: exec_gen.get(),
            }));
        }
        let slot_bytes = pools.ingress.config().slot_bytes;
        if u64::from(binding.window) > slot_bytes {
            return Err(WindowError::Config(ConfigError::WindowOverSlot {
                window: binding.window,
                slot_bytes,
            }));
        }
        let depth = pools.ingress.config().slots;
        if u32::from(credits) > depth {
            return Err(WindowError::Config(ConfigError::CreditsOverDepth {
                credits,
                depth,
            }));
        }
        let ledger = GrantLedger::new(binding.window, credits).map_err(WindowError::Credit)?;
        Ok(Self {
            ctx,
            exec_gen,
            binding,
            pool: pools.ingress.clone(),
            window: binding.window,
            ledger,
            parked: (0..credits).map(|_| None).collect(),
            next_recv: 0,
            aborted: false,
        })
    }

    /// Windows granted and not yet released.
    pub(crate) fn outstanding(&self) -> usize {
        self.ledger.outstanding()
    }

    /// The reader for this stream's channel, bound to this ingress's own `StreamBinding` (never one the caller builds).
    pub(crate) fn reader<'c, R: Read>(
        &self,
        r: R,
        crc: Option<&'c dyn WindowCrc>,
    ) -> IngressReader<'c, R> {
        IngressReader {
            inner: Reader::new(r, self.binding, crc),
            stream_id: self.binding.stream_id,
            execution_gen: self.binding.execution_gen,
        }
    }

    /// Grants the next window, backed by a lease. Returns its `window_seq` (D9-4 sends it as `WindowGrant`).
    ///
    /// # Errors
    /// `Transport(Backpressure)` (`TR_BACKPRESSURE`) when the pool is full, and `Credit(NoCredit)` when every credit is
    /// outstanding: neither grants anything nor aborts the stream. `Transport(StreamTerminated)` after an abort.
    pub(crate) fn grant_window(&mut self) -> Result<u32, WindowError> {
        if self.aborted {
            return Err(WindowError::Transport(TransportError::StreamTerminated));
        }
        // no credit, no lease: a refused credit takes no slot, so it advances no slot's generation (#591 review A3)
        self.ledger.check_grant().map_err(WindowError::Credit)?;
        // SEAM-09 INV-TR-15: the lease first, then the credit; a full pool refuses, allocates nothing (MVP §18 L1229)
        // and issues no credit
        let lease = self
            .pool
            .grant(&self.ctx, self.exec_gen)
            .map_err(WindowError::Transport)?;
        // `check_grant` just passed and nothing ran in between (`&mut self`); a refusal here still drops the lease
        let seq = self.ledger.grant().map_err(WindowError::Credit)?;
        let place = self.place(seq);
        match self.parked.get_mut(place) {
            Some(p @ None) => {
                *p = Some((seq, lease));
                Ok(seq)
            }
            // the ledger never grants more than `credits` consecutive windows, so the place is free; refuse rather
            // than overwrite a parked lease
            _ => {
                self.abort();
                Err(WindowError::Credit(CreditError::BadConfig))
            }
        }
    }

    /// Receives the next posted window into its parked lease, hands it to `sink`, then releases the lease and the
    /// credit.
    ///
    /// # Errors
    /// `Credit(NotGranted)` when no lease is parked for the window (nothing is read), the channel's refusal, the
    /// ledger's refusal or the sink's: each aborts the stream (every parked lease is dropped, zeroed by the kernel).
    pub(crate) fn recv_window<R: Read>(
        &mut self,
        r: &mut IngressReader<'_, R>,
        sink: &mut impl WindowSink,
    ) -> Result<Received, WindowError> {
        if self.aborted {
            return Err(WindowError::Transport(TransportError::StreamTerminated));
        }
        let r = self.recv_inner(r, sink);
        match &r {
            Err(_) => self.abort(),
            // the last window: no more will come, so the leases parked behind unused grants go back now, not when the
            // PUT finishes, and the stream refuses later calls
            Ok(got) if got.end_of_stream => self.abort(),
            Ok(_) => {}
        }
        r
    }

    fn recv_inner<R: Read>(
        &mut self,
        r: &mut IngressReader<'_, R>,
        sink: &mut impl WindowSink,
    ) -> Result<Received, WindowError> {
        // SEAM-09 INV-TR-28: only this stream's reader may fill this stream's scoped leases
        if r.stream_id != self.binding.stream_id || r.execution_gen != self.binding.execution_gen {
            return Err(WindowError::Config(ConfigError::ReaderMismatch));
        }
        let r = &mut r.inner;
        let seq = self.next_recv;
        let place = self.place(seq);
        // SEAM-09 INV-TR-15: a window is read only into a slot granted for it; without a grant nothing is read
        let mut lease = match self.parked.get_mut(place).and_then(Option::take) {
            Some((s, lease)) if s == seq => lease,
            Some(other) => {
                // not this window's lease: put it back for the abort to release, and refuse
                if let Some(p) = self.parked.get_mut(place) {
                    *p = Some(other);
                }
                return Err(WindowError::Credit(CreditError::NotGranted { seq }));
            }
            None => return Err(WindowError::Credit(CreditError::NotGranted { seq })),
        };
        let spare = lease
            .spare(u64::from(self.window))
            .map_err(WindowError::Transport)?;
        let got = r.recv(spare).map_err(WindowError::Channel)?;
        if got.window_seq != seq {
            return Err(WindowError::Credit(CreditError::NotGranted {
                seq: got.window_seq,
            }));
        }
        let len = u32::try_from(got.len).map_err(|_| {
            WindowError::Credit(CreditError::OverWindow {
                len: u32::MAX,
                window: self.window,
            })
        })?;
        lease
            .commit(u64::from(len))
            .map_err(WindowError::Transport)?;
        self.ledger
            .posted(seq, got.logical_offset, len)
            .map_err(WindowError::Credit)?;
        sink.write(lease.view()).map_err(WindowError::Sink)?;
        // SEAM-09 INV-TR-05: the kernel zeroes and clears the slot as the lease drops, before the credit is free
        drop(lease);
        self.ledger.released(seq).map_err(WindowError::Credit)?;
        self.next_recv = seq
            .checked_add(1)
            .ok_or(WindowError::Credit(CreditError::Exhausted))?;
        Ok(got)
    }

    /// The parked place of window `seq`.
    fn place(&self, seq: u32) -> usize {
        // `parked` is never empty (the ledger refuses zero credits) and its length fits a `u16`
        let n = u32::try_from(self.parked.len()).unwrap_or(1).max(1);
        usize::try_from(seq.checked_rem(n).unwrap_or(0)).unwrap_or(0)
    }

    /// Ends the stream: every parked lease is dropped (zeroed and returned by the kernel) and later calls refuse.
    fn abort(&mut self) {
        self.aborted = true;
        for p in self.parked.iter_mut() {
            *p = None;
        }
    }

    /// The owner scope of the lease parked for window `seq` (tests: the scope is the admitted context's).
    #[cfg(test)]
    fn parked_scope(&self, seq: u32) -> Option<nv_stx_transport::class::OwnerScope> {
        match self.parked.get(self.place(seq)) {
            Some(Some((s, lease))) if *s == seq => Some(*lease.buf().scope()),
            _ => None,
        }
    }

    /// The pool slot of the lease parked for window `seq` (tests: which slot a namespace held).
    #[cfg(test)]
    fn parked_slot(&self, seq: u32) -> Option<u32> {
        match self.parked.get(self.place(seq)) {
            Some(Some((s, lease))) if *s == seq => Some(lease.index()),
            _ => None,
        }
    }
}
