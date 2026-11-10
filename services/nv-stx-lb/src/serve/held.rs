//! The held-bytes bound (SEAM-07 §3.3 "rustls receive-buffer use before the SigV4 verdict", 0.5): the pure tracker
//! [`HeldBytes`] and its derived bound [`HELD_BELOW`]. The record cursors that drive it live in `hello::Replay`: the
//! handshake phase's `Budget`, then the head phase's `HeadPhase`. One tracker serves a connection: it is created for
//! the handshake phase and handed over, never re-created, at the end of the handshake.

use super::hello::HelloRefusal;

/// The TLS record header's length: type (1), legacy version (2) and length (2).
const RECORD_HEADER: usize = 5;

/// TLS record type `change_cipher_spec`.
const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
/// TLS record type `handshake`.
const CONTENT_HANDSHAKE: u8 = 22;

/// rustls's read size: the receive buffer grows by `resize(min(allow_max, used + READ_SIZE))` before each read
/// (rustls 0.23.46 `msgs/deframer/buffers.rs` L220).
pub(crate) const RUSTLS_READ_SIZE: usize = 4_096;

/// The receive buffer's 32 KiB capacity class. Not a rustls constant: std's amortized `Vec` growth (`resize` →
/// `reserve`, new capacity max(2 × cap, need)) doubles from the `shrink_to(4,096)` at `used` = 0 (`buffers.rs`
/// L243-L248): 4,096 → 8,192 → 16,384 → 32,768, and to 65,536 iff `need` > 32,768.
pub(crate) const RUSTLS_RECEIVE_CLASS: usize = 32 * 1024;

/// SEAM-07 §3.3 "rustls receive-buffer use before the SigV4 verdict" (0.5): what rustls may hold, in the handshake and
/// during the head read, stays below this, so at every read `need` = `used` + [`RUSTLS_READ_SIZE`] ≤ 32,767 and the buffer never leaves the
/// [`RUSTLS_RECEIVE_CLASS`]. 28,672 today, derived, never a literal.
pub(crate) const HELD_BELOW: usize = RUSTLS_RECEIVE_CLASS - RUSTLS_READ_SIZE;

/// The held-bytes tracker (SEAM-07 §3.3, 0.5): pure, no I/O, no TLS, no bytes. It charges every byte rustls is
/// handed, the header before it is handed and the body on its header, and forgets them once rustls holds nothing:
/// the first read at a record boundary after a record that armed the reset. No per-record overhead is credited: a
/// handshake message joined across records keeps every fragment's header and tag in rustls's buffer until it
/// completes, so any credit under-counts by exactly what a client controls.
///
/// What arms the reset:
/// - handshake phase ([`HeldBytes::record_end`]): a record that leaves no handshake message open and is a
///   ChangeCipherSpec, or a handshake record that ended before the lb saw its server write an encrypted (type-23)
///   record;
/// - head phase ([`HeldBytes::plaintext_returned`]): plaintext taken from rustls.
pub(crate) struct HeldBytes {
    /// The bound: a charge that would reach it is refused.
    below: usize,
    /// Bytes charged since rustls last held nothing.
    held: usize,
    /// A reset is due at the next read that starts a record.
    armed: bool,
    /// The refusal a charge reaching the bound returns: `handshake_bytes` in the handshake phase, `head_held_bytes`
    /// from [`HeldBytes::handed_over`] on.
    refusal: HelloRefusal,
}

impl HeldBytes {
    /// A head-phase tracker that refuses a charge reaching `below` with [`HelloRefusal::HeadHeldBytes`].
    pub(crate) fn new(below: usize) -> Self {
        Self {
            below,
            held: 0,
            armed: false,
            refusal: HelloRefusal::HeadHeldBytes,
        }
    }

    /// A handshake-phase tracker: it refuses a charge reaching `below` with [`HelloRefusal::HandshakeBytes`] (the
    /// owner's fix (1): the existing `handshake_bytes` label) until [`HeldBytes::handed_over`].
    pub(crate) fn handshake(below: usize) -> Self {
        Self {
            refusal: HelloRefusal::HandshakeBytes,
            ..Self::new(below)
        }
    }

    /// The head phase resumes after reads it passed through uncharged (a request body read to its end, keep-alive):
    /// the application took plaintext from those reads, so the count restarts as [`HeldBytes::begin_read`]'s reset
    /// after a take does, and the record in progress (its undecrypted bytes) is charged whole as `record` (its header
    /// and declared body; 0 at a boundary). Not exact: pass-through reads are not record-granular, so rustls may also
    /// hold the plaintext of whole records it decrypted past the body's end and the application has not taken yet (at
    /// most one pass-through read's worth, within rustls's received-plaintext limit); that residual is not charged.
    ///
    /// # Errors
    /// This tracker's refusal when that record alone reaches the bound.
    pub(crate) fn resume(&mut self, record: usize) -> Result<(), HelloRefusal> {
        // SEAM-07 INV-S3-07: the reset a plaintext take earns, then the undecrypted record rustls may hold, whole
        self.held = 0;
        self.armed = false;
        self.admit(record)
    }

    /// A read is about to hand rustls bytes; `at_boundary` when it starts a record whose header is not yet charged.
    ///
    /// rustls processes every complete record after each read, so the record that armed the reset has been processed
    /// by the next read, and nothing after it was handed (record-granular reads). An arming seen anywhere but at a
    /// boundary, which the real flow cannot produce, is dropped: that is conservative.
    pub(crate) fn begin_read(&mut self, at_boundary: bool) {
        // SEAM-07 INV-S3-07: the reset is exact: rustls holds nothing at this boundary
        if self.armed && at_boundary {
            self.held = 0;
        }
        self.armed = false;
    }

    /// Charges a record header (5 bytes) before rustls is handed it.
    ///
    /// # Errors
    /// This tracker's refusal when the charge would reach the bound.
    pub(crate) fn admit_header(&mut self) -> Result<(), HelloRefusal> {
        self.admit(RECORD_HEADER)
    }

    /// Charges a record body of `declared` bytes, decided on its header, before rustls is handed any of it.
    ///
    /// # Errors
    /// This tracker's refusal when the charge would reach the bound.
    pub(crate) fn admit_body(&mut self, declared: usize) -> Result<(), HelloRefusal> {
        self.admit(declared)
    }

    /// Handshake phase: a record of `content_type` has been handed on whole. `message_open` when a plaintext
    /// handshake message is still open at its end; `server_encrypted` when the lb had seen its server write a
    /// type-23 record by then.
    ///
    /// It arms the reset iff no message is open and the record is a ChangeCipherSpec, or a handshake record while
    /// `server_encrypted` is false. Until the server's first encrypted record rustls has no handshake decrypter, so it
    /// processed the record in plaintext: every message in it completed and was discarded, or the connection failed.
    /// A ChangeCipherSpec with no message open makes rustls discard everything up to its end. Never armed: an
    /// encrypted record (the lb cannot see its messages), an alert, and a handshake record after the server's
    /// encrypted write, which rustls drops and keeps under trial decryption (a HYPOTHESIS from reading the rustls
    /// 0.23.46 source, not measured).
    pub(crate) fn record_end(
        &mut self,
        content_type: u8,
        message_open: bool,
        server_encrypted: bool,
    ) {
        // SEAM-07 INV-S3-07: only a record after which rustls holds nothing arms the reset (r4: a handshake record
        // after the server's encrypted write may be dropped and kept by trial decryption, so it never arms)
        if !message_open
            && (content_type == CONTENT_CHANGE_CIPHER_SPEC
                || (content_type == CONTENT_HANDSHAKE && !server_encrypted))
        {
            self.armed = true;
        }
    }

    /// Head phase: `n` plaintext bytes were taken from rustls.
    pub(crate) fn plaintext_returned(&mut self, n: usize) {
        if n > 0 {
            self.armed = true;
        }
    }

    /// The handshake is complete and the tracker moves to the head phase: `held` is carried, never reset here (an
    /// encrypted Finished record may also carry the start of a message rustls joins), any arming is dropped, and a
    /// charge reaching the bound is refused `head_held_bytes` from now on.
    pub(crate) fn handed_over(&mut self) {
        // SEAM-07 INV-S3-07: carried, exact-or-over: rustls may still hold a message the lb cannot see
        self.armed = false;
        self.refusal = HelloRefusal::HeadHeldBytes;
    }

    fn admit(&mut self, bytes: usize) -> Result<(), HelloRefusal> {
        let sum = self.held.checked_add(bytes);
        debug_assert!(sum.is_some(), "held-bytes arithmetic wrapped");
        let Some(sum) = sum else {
            return Err(self.refusal);
        };
        // SEAM-07 INV-S3-07: §3.3 "rustls receive-buffer use before the SigV4 verdict" (0.5): what rustls holds
        // stays below the bound, decided before it is handed the bytes
        // SEAM-07 INV-S3-09: no supported stream reaches the bound (the PRESERVE tests): a legitimate first flight
        // peaks at 16,398 and every plaintext take resets the head phase; what is refused is no supported stream (no
        // supported client sends it), outside INV-S3-09's scope, never an exception to it (§3.3 Q8, Q9, Q12)
        if sum >= self.below {
            return Err(self.refusal);
        }
        self.held = sum;
        Ok(())
    }

    /// Bytes charged since rustls last held nothing.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.held
    }
}

/// A connection's `hello::Replay` is created: the wiring tests' trace restarts. Nothing in other builds.
pub(crate) fn note_connection() {
    #[cfg(test)]
    trace::reset();
}

/// The handshake phase handed rustls `n` bytes of a record of `content_type`, with `server_encrypted` as the write
/// observer saw it after the read: recorded in the wiring tests' trace. Nothing in other builds.
pub(crate) fn note_handshake_read(n: usize, content_type: u8, server_encrypted: bool) {
    #[cfg(test)]
    trace::handshake_read(n, content_type, server_encrypted);
    #[cfg(not(test))]
    let _ = (n, content_type, server_encrypted);
}

/// The handshake phase's inner stream accepted `accepted` of `offered` bytes the server wrote: recorded in the wiring
/// tests' trace. Nothing in other builds.
pub(crate) fn note_write(offered: usize, accepted: usize) {
    #[cfg(test)]
    trace::write(offered, accepted);
    #[cfg(not(test))]
    let _ = (offered, accepted);
}

/// The write observer was fed `n` bytes: recorded in the wiring tests' trace. Nothing in other builds.
pub(crate) fn note_observed(n: usize) {
    #[cfg(test)]
    trace::observed(n);
    #[cfg(not(test))]
    let _ = n;
}

/// The tracker was handed over to the head phase: what it carries, and the write observer's flag, are recorded in the
/// wiring tests' trace. Nothing in other builds.
pub(crate) fn note_head_phase(t: &HeldBytes, server_encrypted: bool) {
    #[cfg(test)]
    trace::handoff(t.held, server_encrypted);
    #[cfg(not(test))]
    let _ = (t, server_encrypted);
}

/// The head phase handed rustls `n` bytes: recorded in the wiring tests' trace. Nothing in other builds.
pub(crate) fn note_read(n: usize) {
    #[cfg(test)]
    trace::read(n);
    #[cfg(not(test))]
    let _ = n;
}

/// A connection's reads and writes through `hello::Replay`, for the wiring tests: the head phase's reads (the bytes
/// handed to rustls and each read's size), the handshake phase's reads (size, record type and the write observer's
/// flag), the server's writes and the handoff. A thread-local of fixed arrays, so it allocates nothing inside the
/// per-connection memory measurement; the lb's serve tests run each connection on the test's thread.
#[cfg(test)]
pub(crate) mod trace {
    use std::cell::RefCell;

    /// The head phase's read sizes kept; later reads are counted, not kept.
    pub(crate) const KEPT: usize = 64;
    /// The handshake phase's reads kept; later reads are counted, not kept.
    pub(crate) const KEPT_HS: usize = 128;

    /// One handshake-phase read.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct HsRead {
        /// Bytes handed to rustls.
        pub(crate) n: usize,
        /// The type of the record the bytes belong to.
        pub(crate) content_type: u8,
        /// The write observer's flag after the read.
        pub(crate) server_encrypted: bool,
    }

    /// The end of the handshake phase.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Handoff {
        /// What the tracker carries into the head phase.
        pub(crate) held: usize,
        /// The write observer's flag.
        pub(crate) server_encrypted: bool,
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Trace {
        /// Bytes handed to rustls in the head phase.
        pub(crate) handed: usize,
        /// Head-phase reads that handed at least one byte.
        pub(crate) reads: usize,
        /// The first [`KEPT`] head-phase reads' sizes.
        pub(crate) sizes: [usize; KEPT],
        /// Bytes handed to rustls in the handshake phase.
        pub(crate) hs_handed: usize,
        /// Handshake-phase reads that handed at least one byte.
        pub(crate) hs_reads: usize,
        /// The first [`KEPT_HS`] handshake-phase reads.
        pub(crate) hs_log: [HsRead; KEPT_HS],
        /// Server writes the inner stream accepted, in the handshake phase.
        pub(crate) writes: usize,
        /// Of those, the ones it accepted only in part.
        pub(crate) partial_writes: usize,
        /// Bytes the inner stream reported accepted, summed over those writes.
        pub(crate) accepted: usize,
        /// Bytes the write observer was fed, summed over its calls: equal to `accepted` when it sees only accepted
        /// bytes (Q13b's oracle for MH10p).
        pub(crate) observed: usize,
        /// The handoff, once the handshake completed.
        pub(crate) handoff: Option<Handoff>,
    }

    const EMPTY: Trace = Trace {
        handed: 0,
        reads: 0,
        sizes: [0; KEPT],
        hs_handed: 0,
        hs_reads: 0,
        hs_log: [HsRead {
            n: 0,
            content_type: 0,
            server_encrypted: false,
        }; KEPT_HS],
        writes: 0,
        partial_writes: 0,
        accepted: 0,
        observed: 0,
        handoff: None,
    };

    thread_local! {
        static TRACE: RefCell<Trace> = const { RefCell::new(EMPTY) };
    }

    pub(crate) fn reset() {
        TRACE.with_borrow_mut(|t| *t = EMPTY);
    }

    pub(crate) fn read(n: usize) {
        if n == 0 {
            return;
        }
        TRACE.with_borrow_mut(|t| {
            t.handed = t.handed.saturating_add(n);
            let i = t.reads;
            if let Some(s) = t.sizes.get_mut(i) {
                *s = n;
            }
            t.reads = t.reads.saturating_add(1);
        });
    }

    pub(crate) fn handshake_read(n: usize, content_type: u8, server_encrypted: bool) {
        if n == 0 {
            return;
        }
        TRACE.with_borrow_mut(|t| {
            t.hs_handed = t.hs_handed.saturating_add(n);
            let i = t.hs_reads;
            if let Some(s) = t.hs_log.get_mut(i) {
                *s = HsRead {
                    n,
                    content_type,
                    server_encrypted,
                };
            }
            t.hs_reads = t.hs_reads.saturating_add(1);
        });
    }

    pub(crate) fn write(offered: usize, accepted: usize) {
        TRACE.with_borrow_mut(|t| {
            t.writes = t.writes.saturating_add(1);
            t.accepted = t.accepted.saturating_add(accepted);
            if accepted < offered {
                t.partial_writes = t.partial_writes.saturating_add(1);
            }
        });
    }

    pub(crate) fn observed(n: usize) {
        TRACE.with_borrow_mut(|t| t.observed = t.observed.saturating_add(n));
    }

    pub(crate) fn handoff(held: usize, server_encrypted: bool) {
        TRACE.with_borrow_mut(|t| {
            t.handoff = Some(Handoff {
                held,
                server_encrypted,
            });
        });
    }

    /// This thread's trace so far (the bed's serve tests read it).
    #[cfg(feature = "bed-file-identity")]
    pub(crate) fn get() -> Trace {
        TRACE.with_borrow(|t| *t)
    }
}

#[cfg(test)]
mod tests {
    // The tracker tier: integer events only, no bytes. The oracle, written as hand-computed literals and never as
    // `HELD_BELOW`: rustls's receive buffer outgrows 32 KiB only when `used` + 4,096 > 32,768, so `used` ≤ 28,671 keeps
    // it; a window of 12,265 bytes without plaintext plus one 16,406-byte record (5 + 16,385 + 16, the largest TLS 1.3
    // record) is admitted.

    use super::*;

    /// Where a record's charge was refused.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum At {
        Header,
        Body,
    }

    /// A record as the head phase sees it: its body length, and whether rustls returns plaintext from it.
    #[derive(Clone, Copy)]
    struct Rec {
        body: usize,
        plaintext: bool,
    }

    const fn rec(body: usize, plaintext: bool) -> Rec {
        Rec { body, plaintext }
    }

    /// Feeds `records` in the real flow's order (a read at the record's boundary, its header charged before it is
    /// handed and its body on the header, then a read inside it, then the plaintext take). Returns the 1-based record
    /// and the part that was refused, if any; a refused charge is checked to be `HeadHeldBytes`.
    fn feed(t: &mut HeldBytes, records: impl IntoIterator<Item = Rec>) -> Option<(usize, At)> {
        for (i, r) in records.into_iter().enumerate() {
            t.begin_read(true);
            if let Err(e) = t.admit_header() {
                assert_eq!(e, HelloRefusal::HeadHeldBytes);
                return Some((i + 1, At::Header));
            }
            if let Err(e) = t.admit_body(r.body) {
                assert_eq!(e, HelloRefusal::HeadHeldBytes);
                return Some((i + 1, At::Body));
            }
            t.begin_read(false);
            if r.plaintext {
                t.plaintext_returned(r.body.min(16_384));
            }
        }
        None
    }

    /// T2's run: 1,200 records of a 20-byte body (25 bytes on the wire).
    fn small(plaintext: bool) -> impl Iterator<Item = Rec> {
        std::iter::repeat_n(rec(20, plaintext), 1_200)
    }

    /// T1 DENY: a full record (body 16,384, held 16,389), then a record of body 12,278 is refused on its header's
    /// declared length: 16,394 + 12,278 = 28,672.
    #[test]
    fn held_bytes_t1_edge_deny() {
        let mut t = HeldBytes::new(HELD_BELOW);
        let r = feed(&mut t, [rec(16_384, false), rec(12_278, false)]);
        assert_eq!(r, Some((2, At::Body)), "refused on its header's length");
        assert_eq!(t.held(), 16_394, "its header charged, its body not");
    }

    /// T1 PRESERVE: the same with body 12,277 is admitted at 28,671.
    #[test]
    fn held_bytes_t1_edge_preserve() {
        let mut t = HeldBytes::new(HELD_BELOW);
        assert_eq!(feed(&mut t, [rec(16_384, false), rec(12_277, false)]), None);
        assert_eq!(t.held(), 28_671);
    }

    /// T2 DENY: no plaintext, records of 25 wire bytes: record 1,147 is refused on its body (28,655 + 20 = 28,675; the
    /// header counts, so a tracker that skipped headers would stop at record 1,434 instead).
    #[test]
    fn held_bytes_t2_small_records_deny() {
        let mut t = HeldBytes::new(HELD_BELOW);
        assert_eq!(feed(&mut t, small(false)), Some((1_147, At::Body)));
        assert_eq!(t.held(), 28_655);
    }

    /// T2 PRESERVE: the same records each yielding plaintext: all 30,000 bytes are admitted.
    #[test]
    fn held_bytes_t2_small_records_preserve() {
        let mut t = HeldBytes::new(HELD_BELOW);
        assert_eq!(feed(&mut t, small(true)), None);
        let wire: usize = small(true).map(|r| r.body + 5).sum();
        assert_eq!(
            wire, 30_000,
            "harness: every one of these bytes was admitted"
        );
        assert_eq!(t.held(), 25, "only the last record is held");
    }

    /// T3: plaintext after record 1 leaves its 25 bytes charged until the next read at a boundary resets them; T2's
    /// run after that reset is refused at its own 1,147th record (a reset at every read, or a flag never cleared,
    /// admits all of it; no reset refuses it at its 1,146th).
    #[test]
    fn held_bytes_t3_reset_deny() {
        let mut t = HeldBytes::new(HELD_BELOW);
        assert_eq!(feed(&mut t, [rec(20, true)]), None);
        assert_eq!(
            t.held(),
            25,
            "the reset waits for the next read at a boundary"
        );
        assert_eq!(feed(&mut t, small(false)), Some((1_147, At::Body)));
        assert_eq!(t.held(), 28_655);
    }

    /// T3b: plaintext reported between a record's header and body is dropped at the next read, which is inside the
    /// record: T2's run whose first record sees it is refused at T2's own point, record 1,147.
    #[test]
    fn held_bytes_t3b_mid_record_plaintext_deny() {
        let mut t = HeldBytes::new(HELD_BELOW);
        t.begin_read(true);
        t.admit_header().expect("header");
        t.admit_body(20).expect("body");
        t.plaintext_returned(1);
        t.begin_read(false);
        assert_eq!(t.held(), 25);
        assert_eq!(
            feed(&mut t, std::iter::repeat_n(rec(20, false), 1_199)),
            Some((1_146, At::Body)),
            "record 1,147 of the run that began with the record above"
        );
        assert_eq!(t.held(), 28_655);
    }

    /// T4 PRESERVE: the unpadded worst case without plaintext, 32 empty records (22 bytes) and 32 KeyUpdates (27),
    /// then a full 16,406-byte record: 17,974 admitted; its plaintext then resets to 0 at the next read.
    #[test]
    fn held_bytes_t4_unpadded_peak_preserve() {
        let mut t = HeldBytes::new(HELD_BELOW);
        let run = std::iter::repeat_n(rec(17, false), 32)
            .chain(std::iter::repeat_n(rec(22, false), 32))
            .chain([rec(16_401, true)]);
        assert_eq!(feed(&mut t, run), None);
        assert_eq!(t.held(), 17_974);
        t.begin_read(true);
        assert_eq!(t.held(), 0);
    }

    /// T4b DENY: one record without plaintext of 12,266 wire bytes, then a 16,406-byte record: refused on the second
    /// record's header, against its declared body (12,271 + 16,401 = 28,672).
    #[test]
    fn held_bytes_t4b_edge_deny() {
        let mut t = HeldBytes::new(HELD_BELOW);
        let r = feed(&mut t, [rec(12_266 - 5, false), rec(16_401, true)]);
        assert_eq!(r, Some((2, At::Body)));
        assert_eq!(t.held(), 12_271);
    }

    /// T4b PRESERVE: the same with 12,265 wire bytes before it is admitted at 28,671.
    #[test]
    fn held_bytes_t4b_edge_preserve() {
        let mut t = HeldBytes::new(HELD_BELOW);
        assert_eq!(
            feed(&mut t, [rec(12_265 - 5, false), rec(16_401, true)]),
            None
        );
        assert_eq!(t.held(), 28_671);
    }

    /// T5, the refused class (Q8: an unsupported stream outside INV-S3-09's scope, SEAM-07 §3.3):
    /// empty records (22 bytes) and KeyUpdates (27 bytes) alternating, no plaintext. rustls accepts this without
    /// bound; the tracker refuses record 1,171, an empty one, on its body (28,670 + 17).
    #[test]
    fn held_bytes_t5_refused_class_deny() {
        let mut t = HeldBytes::new(HELD_BELOW);
        let run = (0..2_000).map(|i| rec(if i % 2 == 0 { 17 } else { 22 }, false));
        assert_eq!(feed(&mut t, run), Some((1_171, At::Body)));
        assert_eq!(t.held(), 28_670);
    }

    // ---- the handshake phase (r4) ----------------------------------------------------------------------------------
    //
    // The same oracle, and the same integer events, plus each record's content type, whether a plaintext handshake
    // message is still open at its end, and whether the lb had seen its server write a type-23 record by then. A
    // ClientHello at the cap is 16,388 message bytes (16,384 + its 4-byte header), framed by clients as 16,384 + 4.

    const CCS: u8 = 20;
    const ALERT: u8 = 21;
    const HS: u8 = 22;
    const APP: u8 = 23;

    /// A handshake-phase record as the tracker sees it.
    #[derive(Clone, Copy)]
    struct Hs {
        ty: u8,
        body: usize,
        /// A plaintext handshake message is still open at its end.
        open: bool,
        /// The lb had seen its server write a type-23 record by its end.
        enc: bool,
    }

    const fn hs(ty: u8, body: usize, open: bool, enc: bool) -> Hs {
        Hs {
            ty,
            body,
            open,
            enc,
        }
    }

    /// Feeds `records` in the handshake phase's order (a read at the record's boundary, its header charged before it
    /// is handed and its body on the header, a read inside it, then its end). Returns the 1-based record and part
    /// refused, if any (checked to be `HandshakeBytes`), and the peak of `held`.
    fn feed_hs(
        t: &mut HeldBytes,
        records: impl IntoIterator<Item = Hs>,
    ) -> (Option<(usize, At)>, usize) {
        let mut peak = t.held();
        for (i, r) in records.into_iter().enumerate() {
            t.begin_read(true);
            if let Err(e) = t.admit_header() {
                assert_eq!(e, HelloRefusal::HandshakeBytes);
                return (Some((i + 1, At::Header)), peak);
            }
            if let Err(e) = t.admit_body(r.body) {
                assert_eq!(e, HelloRefusal::HandshakeBytes);
                return (Some((i + 1, At::Body)), peak);
            }
            peak = peak.max(t.held());
            t.begin_read(false);
            t.record_end(r.ty, r.open, r.enc);
        }
        (None, peak)
    }

    /// A ClientHello at the cap as clients frame it: 16,384 with the message open, then its last 4 bytes.
    fn hello_at_the_cap(enc: bool) -> [Hs; 2] {
        [hs(HS, 16_384, true, enc), hs(HS, 4, false, enc)]
    }

    /// T-HS1 DENY: a handshake message open across a 16,384-byte record and a second record of body 12,278 is
    /// refused on the second record's header: 16,389 + 5 + 12,278 = 28,672.
    #[test]
    fn held_bytes_t_hs1_split_deny() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, _) = feed_hs(
            &mut t,
            [hs(HS, 16_384, true, false), hs(HS, 12_278, true, false)],
        );
        assert_eq!(r, Some((2, At::Body)), "refused on its header's length");
        assert_eq!(t.held(), 16_394);
    }

    /// T-HS1 PRESERVE: the same with body 12,277 is admitted (at 28,671). The PRESERVE tests assert admission only;
    /// the exact counts are their DENY twins'.
    #[test]
    fn held_bytes_t_hs1_split_preserve() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, _) = feed_hs(
            &mut t,
            [hs(HS, 16_384, true, false), hs(HS, 12_277, true, false)],
        );
        assert_eq!(r, None);
        assert!(t.held() <= 28_671);
    }

    /// T-HS2 DENY: a ClientHello at the cap, 16,384 of it open in record 1; record 2 holds its last 4 bytes and
    /// 12,274 trailing bytes (body 12,278): refused on record 2's header (16,389 + 5 + 12,278 = 28,672).
    #[test]
    fn held_bytes_t_hs2_trailing_bytes_deny() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, _) = feed_hs(
            &mut t,
            [hs(HS, 16_384, true, false), hs(HS, 12_278, true, false)],
        );
        assert_eq!(r, Some((2, At::Body)));
    }

    /// T-HS2 PRESERVE: body 12,277 is admitted at 28,671 (rustls then refuses the trailing bytes itself); and records
    /// of 12,000 and 16,384 are admitted at 28,394, so `used` stays at or under 28,393 and the buffer does not double.
    #[test]
    fn held_bytes_t_hs2_trailing_bytes_preserve() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, _) = feed_hs(
            &mut t,
            [hs(HS, 16_384, true, false), hs(HS, 12_277, true, false)],
        );
        assert_eq!(r, None);
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, _) = feed_hs(
            &mut t,
            [hs(HS, 12_000, true, false), hs(HS, 16_384, true, false)],
        );
        assert_eq!(r, None);
        assert!(t.held() <= 28_394);
    }

    /// T-HS3: encrypted records never arm the reset: 1,200 type-23 records of a 20-byte body are refused at record
    /// 1,147 (28,655 + 20), as T2 is (the tracker alone; `Budget`'s 1,024-byte encrypted bound is not in this tier).
    #[test]
    fn held_bytes_t_hs3_encrypted_never_arms_deny() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, _) = feed_hs(&mut t, std::iter::repeat_n(hs(APP, 20, false, true), 1_200));
        assert_eq!(r, Some((1_147, At::Body)));
        assert_eq!(t.held(), 28_655);
    }

    /// T-HS4 PRESERVE, the legitimate first flights. Each peaks at 16,398 (a ClientHello at the cap as clients frame
    /// it) and holds only the encrypted Finished (74 bytes with SHA-384: 5 + 4 + 48 + 1 + 16) at the handoff:
    /// - the ClientHello, the server's encrypted write, a ChangeCipherSpec, the Finished;
    /// - a HelloRetryRequest: ClientHello 1 (the HRR flight is types 22 and 20, so no encrypted write), a
    ///   ChangeCipherSpec, ClientHello 2 (still before the encrypted write), then the encrypted write and the
    ///   Finished;
    /// - no ChangeCipherSpec.
    #[test]
    fn held_bytes_t_hs4_legitimate_first_flights_preserve() {
        let finished = hs(APP, 69, false, true);
        let flights: [(&str, Vec<Hs>); 3] = [
            (
                "ClientHello, CCS, Finished",
                [
                    &hello_at_the_cap(false)[..],
                    &[hs(CCS, 1, false, true), finished],
                ]
                .concat(),
            ),
            (
                "HelloRetryRequest",
                [
                    &hello_at_the_cap(false)[..],
                    &[hs(CCS, 1, false, false)],
                    &hello_at_the_cap(false)[..],
                    &[finished],
                ]
                .concat(),
            ),
            (
                "no CCS",
                [&hello_at_the_cap(false)[..], &[finished]].concat(),
            ),
        ];
        for (name, flight) in flights {
            let mut t = HeldBytes::handshake(HELD_BELOW);
            let (r, peak) = feed_hs(&mut t, flight);
            assert_eq!(r, None, "{name}");
            assert!(peak <= 16_398, "{name}: the window peak {peak}");
            assert_eq!(t.held(), 74, "{name}: only the Finished at the handoff");
        }
    }

    /// A ClientHello at the cap in `k` records: `k - 1` open records of a 6-byte body, then the rest, closed.
    fn fragmented(k: usize) -> Vec<Hs> {
        let mut v = vec![hs(HS, 6, true, false); k - 1];
        v.push(hs(HS, 16_388 - 6 * (k - 1), false, false));
        v
    }

    /// T-HS5 DENY: a ClientHello at the cap in 2,457 records is refused on its last record, whose body takes the
    /// window to 16,388 + 5 × 2,457 = 28,673.
    #[test]
    fn held_bytes_t_hs5_fragmentation_edge_deny() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, _) = feed_hs(&mut t, fragmented(2_457));
        assert_eq!(r, Some((2_457, At::Body)));
    }

    /// T-HS5 PRESERVE: in 2,456 records it is admitted at 16,388 + 5 × 2,456 = 28,668.
    #[test]
    fn held_bytes_t_hs5_fragmentation_edge_preserve() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, peak) = feed_hs(&mut t, fragmented(2_456));
        assert_eq!(r, None);
        assert!(peak <= 28_668, "{peak}");
    }

    /// T-HO: after T-HS4's first flight the handoff carries the 74-byte Finished (never reset there). A padded empty
    /// head record of 16,406 bytes with no plaintext, then a head record of body 12,187, is refused on that record's
    /// header with `head_held_bytes` (74 + 16,406 + 5 + 12,187 = 28,672).
    #[test]
    fn held_bytes_t_ho_handoff_deny() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let flight = [
            &hello_at_the_cap(false)[..],
            &[hs(CCS, 1, false, true), hs(APP, 69, false, true)],
        ]
        .concat();
        assert_eq!(feed_hs(&mut t, flight).0, None);
        t.handed_over();
        assert_eq!(t.held(), 74, "carried, not reset");
        assert_eq!(
            feed(&mut t, [rec(16_401, false), rec(12_187, false)]),
            Some((2, At::Body)),
            "refused with head_held_bytes (feed checks the label)"
        );
        assert_eq!(t.held(), 16_485);
    }

    /// T-HO PRESERVE: the same with body 12,186 is admitted at 28,671.
    #[test]
    fn held_bytes_t_ho_handoff_preserve() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let flight = [
            &hello_at_the_cap(false)[..],
            &[hs(CCS, 1, false, true), hs(APP, 69, false, true)],
        ]
        .concat();
        assert_eq!(feed_hs(&mut t, flight).0, None);
        t.handed_over();
        assert_eq!(feed(&mut t, [rec(16_401, false), rec(12_186, false)]), None);
        assert!(t.held() <= 28_671);
    }

    /// T-HS6's fixture (trial-decryption hiding, a HYPOTHESIS from reading the rustls 0.23.46 source; plain integers
    /// here, no bytes): a ClientHello (512, closed, before the server's encrypted write), then 3,600 zero-length
    /// type-23 records (18,000), then `mid`, then `ccs` ChangeCipherSpecs, a 1,024-byte type-23 record (1,029), and a
    /// handshake record of body `l` still open. `enc` is the server-write flag at every record from the ClientHello's
    /// end up to `mid`'s; after `mid` it is set.
    fn hiding(mid: Hs, ccs: usize, l: usize) -> Vec<Hs> {
        let mut v = vec![hs(HS, 512, false, false)];
        v.extend(std::iter::repeat_n(hs(APP, 0, false, mid.enc), 3_600));
        v.push(mid);
        v.extend(std::iter::repeat_n(hs(CCS, 1, false, true), ccs));
        v.push(hs(APP, 1_024, false, true));
        v.push(hs(HS, l, true, true));
        v
    }

    /// T-HS6 DENY, the XO's condition (MH10's killer): a 9-byte type-22 record whose message closes, seen AFTER the
    /// server's first encrypted write, does not arm the reset. The count keeps growing and the open record of body
    /// 9,629 is refused on its header: 18,000 + 9 + 1,029 + 5 + 9,629 = 28,672.
    #[test]
    fn held_bytes_t_hs6_a_handshake_record_after_the_servers_encrypted_write_does_not_arm_deny() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, _) = feed_hs(&mut t, hiding(hs(HS, 4, false, true), 0, 9_629));
        assert_eq!(r, Some((3_604, At::Body)), "refused at the cap");
        assert_eq!(t.held(), 19_043, "nothing was reset after the ClientHello");
    }

    /// T-HS6 PRESERVE, the XO's condition: the same record BEFORE the server's encrypted write arms the reset, so the
    /// same open record of body 9,629 is admitted at 1,029 + 5 + 9,629 = 10,663.
    #[test]
    fn held_bytes_t_hs6_a_handshake_record_before_the_servers_encrypted_write_arms_preserve() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, _) = feed_hs(&mut t, hiding(hs(HS, 4, false, false), 0, 9_629));
        assert_eq!(r, None);
        assert!(t.held() <= 10_663);
    }

    /// T-HS6 PRESERVE (a): after the encrypted write, body 9,628 is admitted at 28,671 (the DENY's edge).
    #[test]
    fn held_bytes_t_hs6_edge_preserve() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, _) = feed_hs(&mut t, hiding(hs(HS, 4, false, true), 0, 9_628));
        assert_eq!(r, None);
        assert!(t.held() <= 28_671);
    }

    /// T-HS6 (b), the XO's condition: a ChangeCipherSpec with no message open always arms, before or after the
    /// server's encrypted write: one after the 9-byte record resets there, and body 9,629 is admitted at 10,663.
    #[test]
    fn held_bytes_t_hs6_a_change_cipher_spec_always_arms_preserve() {
        for enc in [false, true] {
            let mut t = HeldBytes::handshake(HELD_BELOW);
            let mut flight = hiding(hs(HS, 4, false, true), 0, 9_629);
            flight.insert(3_602, hs(CCS, 1, false, enc));
            let (r, _) = feed_hs(&mut t, flight);
            assert_eq!(r, None, "server write seen: {enc}");
            assert!(t.held() <= 10_663, "server write seen: {enc}");
        }
    }

    /// A ChangeCipherSpec inside an open handshake message does not arm (rustls fails it; not arming is
    /// conservative): the open record after it is refused on its header, 16,389 + 6 + 5 + 12,272 = 28,672.
    #[test]
    fn held_bytes_t_hs6_a_change_cipher_spec_inside_a_message_does_not_arm_deny() {
        let mut t = HeldBytes::handshake(HELD_BELOW);
        let (r, _) = feed_hs(
            &mut t,
            [
                hs(HS, 16_384, true, false),
                hs(CCS, 1, true, false),
                hs(HS, 12_272, true, false),
            ],
        );
        assert_eq!(r, Some((3, At::Body)));
        assert_eq!(t.held(), 16_400);
    }

    /// T-HS7 DENY, the XO's condition (MH11's killer): an alert never arms. T-HS6's fixture with the 9-byte record
    /// replaced by an 8-byte alert (body 3), before or after the server's encrypted write: the open record of body
    /// 9,630 is refused on its header (18,000 + 8 + 1,029 + 5 + 9,630 = 28,672); 9,629 is admitted at 28,671.
    #[test]
    fn held_bytes_t_hs7_an_alert_never_arms_deny() {
        for enc in [false, true] {
            let mut t = HeldBytes::handshake(HELD_BELOW);
            let (r, _) = feed_hs(&mut t, hiding(hs(ALERT, 3, false, enc), 0, 9_630));
            assert_eq!(r, Some((3_604, At::Body)), "server write seen: {enc}");
            let mut t = HeldBytes::handshake(HELD_BELOW);
            let (r, _) = feed_hs(&mut t, hiding(hs(ALERT, 3, false, enc), 0, 9_629));
            assert_eq!((r, t.held()), (None, 28_671), "server write seen: {enc}");
        }
    }
}
