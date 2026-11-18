//! S4.12b part (b) (XO MAJOR, durability; SEAM-05 owner nv-stx's conditions a-f and SEAM-14/SEAM-15 owner nv-stx7's
//! conditions 1-8 with R1'-R4, 17 November 2026): what the host lends the parity scrub so that it can repair a lost
//! DATA member of a SEALED stripe, which before only a GET's own window could (R1g).
//!
//! The scrub never decrypts for anyone. For each sealed data member it found unreadable it rebuilds the member's
//! ciphertext from the stripe (checked against the descriptor CRC32C), frames it with the member's escrowed header
//! (the R1g header), checks the directory's facts and `payload_crc32c` against it, and then has the record OPENED once,
//! off the async executor, into a private buffer that a drop guard zeroizes on every exit. Only when the AEAD verify
//! succeeded and the KMS session's revocation sequence is unchanged since the unwrap is the CIPHERTEXT offered to the
//! existing R1g repair (`offer_repair`), whose apply-time recheck is unchanged. No key, DEK or plaintext reaches EC or
//! repair.
//!
//! The context the open runs under is never a request's: it is the kernel's scrub-open context
//! (`nv_stx_kernel::authority::mint_scrub_open_context`, operation `SCRUB_OPEN`), minted per stripe through the host's
//! [`ScrubOpenMint`], and checked here against the stripe's bucket and namespace before any open.
//!
//! [`ScrubOpenBudget`] bounds one namespace's opens in one pass: at most [`SCRUB_OPENS_PER_PASS`], one in flight, and
//! none after a `RATE_LIMITED` or `UNAVAILABLE` answer (the host then holds the namespace until a later full pass at
//! least 60 s on, nv-stx7's R2). A member the budget, the hold or a KMS refusal leaves unopened is "unverifiable this
//! pass": never offered, never counted as `scrub_bad` and never an integrity finding; the next pass retries it.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use nv_stx_types::context::RequestContext;
use nv_stx_types::id::BucketId;

use super::seal::RecordOpener;

/// (nv-stx7's condition 6, nv-stx's (e)) The most sealed members one namespace's scrub opens in one pass; the rest are
/// unverifiable this pass and retried by the next.
pub const SCRUB_OPENS_PER_PASS: usize = 8;

/// What [`ScrubOpenMint::mint`] answers, `T` being `Arc<RequestContext>` (generic so that the alias never names the
/// kernel-minted type: SEAM-01 INV-WS-40 reads an alias naming it as a rename).
pub type MintedOpen<'a, T> = Pin<Box<dyn Future<Output = Option<T>> + Send + 'a>>;

/// The host's per-stripe mint of the kernel's scrub-open context for one namespace (nv-stx's (b): always minted by the
/// kernel, per stripe, never a noted request context).
pub trait ScrubOpenMint: Send + Sync {
    /// The kernel's scrub-open context for `bucket` of the host's namespace, minted now from a live view; `None` when
    /// the view is not read or the kernel refuses (logged by the host).
    fn mint(&self, bucket: BucketId) -> MintedOpen<'_, Arc<RequestContext>>;
}

/// What the host lends one namespace's scrub for one pass: the record opener (CP-011's in a product build), the
/// per-stripe mint and the pass's budget.
pub struct ScrubOpen<'a> {
    /// Opens a sealed record once ([`RecordOpener::open_for_scrub`]).
    pub opener: Arc<dyn RecordOpener>,
    /// The kernel's scrub-open context, per stripe.
    pub mint: &'a dyn ScrubOpenMint,
    /// The namespace's budget for this pass.
    pub budget: &'a ScrubOpenBudget,
}

/// One namespace's scrub opens in one pass: the cap, the one-in-flight rule, the stop after a busy KMS answer, the
/// private plaintext buffers alive, and the counts the host reports.
#[derive(Debug)]
pub struct ScrubOpenBudget {
    left: AtomicUsize,
    stopped: AtomicBool,
    busy: AtomicBool,
    in_flight: AtomicBool,
    live: Arc<AtomicUsize>,
    unverifiable: AtomicUsize,
    integrity: AtomicUsize,
    offered: AtomicUsize,
    opens: AtomicUsize,
}

impl ScrubOpenBudget {
    /// A budget of `cap` opens.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            left: AtomicUsize::new(cap),
            stopped: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            in_flight: AtomicBool::new(false),
            live: Arc::new(AtomicUsize::new(0)),
            unverifiable: AtomicUsize::new(0),
            integrity: AtomicUsize::new(0),
            offered: AtomicUsize::new(0),
            opens: AtomicUsize::new(0),
        }
    }

    /// (nv-stx7's R2) A namespace the host holds after a busy answer: no open this pass.
    #[must_use]
    pub fn held() -> Self {
        let b = Self::new(0);
        b.stopped.store(true, Ordering::Release);
        b
    }

    /// Whether a `RATE_LIMITED` or `UNAVAILABLE` answer (or an unreachable KMS) stopped this pass's opens: the host
    /// then holds the namespace (nv-stx7's R2).
    #[must_use]
    pub fn busy_answered(&self) -> bool {
        self.busy.load(Ordering::Acquire)
    }

    /// Sealed members left unverifiable this pass (budget, hold, a KMS refusal, a moved revocation sequence).
    #[must_use]
    pub fn unverifiable(&self) -> usize {
        self.unverifiable.load(Ordering::Acquire)
    }

    /// Sealed members whose open failed under a granted key, or whose context the guard refused (integrity findings).
    #[must_use]
    pub fn integrity(&self) -> usize {
        self.integrity.load(Ordering::Acquire)
    }

    /// Sealed members whose verified ciphertext was offered for repair.
    #[must_use]
    pub fn offered(&self) -> usize {
        self.offered.load(Ordering::Acquire)
    }

    /// Opens attempted (each one unwrap at the KMS).
    #[must_use]
    pub fn opens(&self) -> usize {
        self.opens.load(Ordering::Acquire)
    }

    /// The scrub's private plaintext buffers alive now (0 whenever an offer is made).
    #[must_use]
    pub fn live_plaintexts(&self) -> usize {
        self.live.load(Ordering::Acquire)
    }

    /// One open's slot: `None` when the pass is stopped, the cap is spent, or another open is in flight.
    pub(crate) fn take(&self) -> Option<InFlight<'_>> {
        if self.stopped.load(Ordering::Acquire) {
            return None;
        }
        // nv-stx7's condition 6 (SEAM-15): at most one scrub unwrap in flight per namespace
        if self.in_flight.swap(true, Ordering::AcqRel) {
            return None;
        }
        let taken = self
            .left
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok();
        if !taken {
            self.in_flight.store(false, Ordering::Release);
            return None;
        }
        Some(InFlight(self))
    }

    /// (nv-stx7's R2) A busy answer: no further open of this namespace this pass, with no retry loop.
    pub(crate) fn stop_busy(&self) {
        self.busy.store(true, Ordering::Release);
        self.stopped.store(true, Ordering::Release);
    }

    pub(crate) fn note_unverifiable(&self) {
        self.unverifiable.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn note_integrity(&self) {
        self.integrity.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn note_offered(&self) {
        self.offered.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn note_open(&self) {
        self.opens.fetch_add(1, Ordering::AcqRel);
    }

    /// A private plaintext buffer holding a copy of `ciphertext`, counted alive until it is dropped.
    pub(crate) fn private_copy(&self, ciphertext: &[u8]) -> PrivatePlain {
        PrivatePlain::new(ciphertext, Arc::clone(&self.live))
    }
}

/// An open's slot of a [`ScrubOpenBudget`]; dropping it lets the next open of the namespace start.
pub(crate) struct InFlight<'a>(&'a ScrubOpenBudget);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.in_flight.store(false, Ordering::Release);
    }
}

/// (nv-stx7's condition 4, nv-stx's (c); SEAM-15 INV-KEY-12) The scrub's private buffer: it holds the ciphertext an
/// open turns into plaintext in place, is never leased, logged, returned or copied, and is zeroized by its drop on
/// every exit (success, error, early return and unwind alike), never by a trailing wipe a path could skip.
pub(crate) struct PrivatePlain {
    buf: Vec<u8>,
    live: Arc<AtomicUsize>,
}

impl PrivatePlain {
    fn new(bytes: &[u8], live: Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::AcqRel);
        Self {
            buf: bytes.to_vec(),
            live,
        }
    }

    /// The buffer the opener works in.
    pub(crate) fn as_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

/// Zeroes `buf` before it is freed. This crate forbids `unsafe`: the fill is kept by a compiler fence and `black_box`,
/// as `get::wipe` keeps it.
fn zeroize(buf: &mut [u8]) {
    buf.fill(0);
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    core::hint::black_box(&*buf);
}

impl Drop for PrivatePlain {
    fn drop(&mut self) {
        zeroize(&mut self.buf);
        self.live.fetch_sub(1, Ordering::AcqRel);
    }
}

impl core::fmt::Debug for PrivatePlain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-15 INV-KEY-27: never the bytes
        f.debug_struct("PrivatePlain")
            .field("len", &self.buf.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    /// nv-stx's (c): the private buffer is zeroized and uncounted on every exit, an unwind included; ALLOW: while it is
    /// alive it is counted and holds the copy.
    #[test]
    fn the_private_buffer_is_zeroized_and_released_on_every_exit_an_unwind_included() {
        let b = ScrubOpenBudget::new(1);
        {
            let mut p = b.private_copy(b"secret!!");
            assert_eq!(b.live_plaintexts(), 1);
            assert_eq!(p.as_mut(), b"secret!!");
        }
        assert_eq!(b.live_plaintexts(), 0, "dropped on a normal exit");
        let live = Arc::clone(&b.live);
        let caught = std::panic::catch_unwind(move || {
            let mut p = PrivatePlain::new(b"secret!!", live);
            p.as_mut()[0] = b'x';
            panic!("an opener panicked mid-open");
        });
        assert!(caught.is_err());
        assert_eq!(b.live_plaintexts(), 0, "dropped on an unwind");
        // the drop's fill, on a buffer the test can still read (a freed buffer cannot be read without `unsafe`)
        let mut bytes = *b"secret!!";
        zeroize(&mut bytes);
        assert_eq!(bytes, [0u8; 8]);
    }

    /// nv-stx7's condition 6 and R2: the cap, one open in flight, and the stop after a busy answer; a held namespace
    /// opens nothing.
    #[test]
    fn the_budget_caps_opens_keeps_one_in_flight_and_stops_after_a_busy_answer() {
        let b = ScrubOpenBudget::new(2);
        let first = b.take().unwrap();
        assert!(b.take().is_none(), "one open in flight per namespace");
        drop(first);
        let second = b.take().unwrap();
        drop(second);
        assert!(b.take().is_none(), "the per-pass cap");
        let c = ScrubOpenBudget::new(5);
        c.stop_busy();
        assert!(
            c.take().is_none() && c.busy_answered(),
            "stopped after a busy answer"
        );
        let h = ScrubOpenBudget::held();
        assert!(
            h.take().is_none() && !h.busy_answered(),
            "a held namespace opens nothing"
        );
    }
}
