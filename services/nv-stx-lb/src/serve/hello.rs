//! The pre-handshake ClientHello check (SEAM-07 §3.3 "ClientHello declared length", 0.4).
//!
//! rustls joins a handshake message across records, up to 0xffff bytes, before it can refuse it. So the lb reads the
//! first [`PREFIX_LEN`] bytes of a connection itself (the record header and the handshake header of the first
//! record), checks them, and only then hands the connection to rustls with those bytes replayed unchanged
//! ([`Replay`]). A ClientHello that declares more than [`CLIENT_HELLO_MAX`] bytes never reaches rustls, so nothing
//! is joined for it.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

use super::held::{self, HELD_BELOW, HeldBytes};

/// SEAM-07 §3.3: the largest declared ClientHello handshake body the lb hands to rustls (2^14, one TLS plaintext
/// record).
pub(crate) const CLIENT_HELLO_MAX: u32 = 16_384;

/// The bytes read before rustls: the 5-byte record header and the 4-byte handshake header of the first record.
pub(crate) const PREFIX_LEN: usize = 9;

/// TLS record type `handshake`.
const CONTENT_HANDSHAKE: u8 = 22;
/// Handshake type `client_hello`.
const CLIENT_HELLO: u8 = 1;
/// The legacy record versions a first record may carry (TLS 1.0 to 1.2 framing; TLS 1.3 keeps 0x0301 or 0x0303).
const RECORD_VERSIONS: core::ops::RangeInclusive<u16> = 0x0301..=0x0303;
/// The handshake header's length: type (1) and uint24 length (3).
const HANDSHAKE_HEADER: u16 = 4;

/// Why a first record is refused. The connection is closed with no alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HelloRefusal {
    /// The record type is not `handshake` (22).
    NotHandshake,
    /// The legacy record version is outside 0x0301..=0x0303.
    RecordVersion,
    /// The record is shorter than the 4-byte handshake header (real clients never split it).
    SplitHeader,
    /// The handshake type is not `client_hello` (1).
    NotClientHello,
    /// The ClientHello declares more than [`CLIENT_HELLO_MAX`] bytes.
    TooLong,
    /// The client sent [`HANDSHAKE_BYTES_MAX`] bytes and the handshake is still open, or, before the handshake
    /// completes, the bytes rustls would hold reached [`HELD_BELOW`] (SEAM-07 §3.3, 0.5; never returned by
    /// [`check`]).
    HandshakeBytes,
    /// During the head read, the bytes rustls would hold reached [`HELD_BELOW`] (SEAM-07 §3.3 "rustls receive-buffer
    /// use before the SigV4 verdict", 0.5; never returned by [`check`]).
    HeadHeldBytes,
}

impl HelloRefusal {
    /// The reason label of a refused connection (SEAM-07 §3.3: logged under it, counted once the SEAM-18 metric row
    /// exists; no error code).
    pub(crate) fn label(self) -> &'static str {
        match self {
            HelloRefusal::NotHandshake => "not_handshake",
            HelloRefusal::RecordVersion => "record_version",
            HelloRefusal::SplitHeader => "split_header",
            HelloRefusal::NotClientHello => "not_client_hello",
            HelloRefusal::TooLong => "client_hello_too_long",
            HelloRefusal::HandshakeBytes => "handshake_bytes",
            HelloRefusal::HeadHeldBytes => "head_held_bytes",
        }
    }
}

/// Checks the first [`PREFIX_LEN`] bytes of a connection, in this order: record type, record version, record
/// length, handshake type, declared length.
///
/// # Errors
/// The first failing check.
pub(crate) fn check(prefix: &[u8; PREFIX_LEN]) -> Result<(), HelloRefusal> {
    let [ty, v0, v1, l0, l1, hs, hl0, hl1, hl2] = *prefix;
    if ty != CONTENT_HANDSHAKE {
        return Err(HelloRefusal::NotHandshake);
    }
    if !RECORD_VERSIONS.contains(&u16::from_be_bytes([v0, v1])) {
        return Err(HelloRefusal::RecordVersion);
    }
    if u16::from_be_bytes([l0, l1]) < HANDSHAKE_HEADER {
        return Err(HelloRefusal::SplitHeader);
    }
    if hs != CLIENT_HELLO {
        return Err(HelloRefusal::NotClientHello);
    }
    // SEAM-07 INV-S3-07: the pre-auth parser's allocation is bounded before rustls joins anything
    if u32::from_be_bytes([0, hl0, hl1, hl2]) > CLIENT_HELLO_MAX {
        return Err(HelloRefusal::TooLong);
    }
    Ok(())
}

/// The TLS record header's length: type (1), legacy version (2) and length (2).
const RECORD_HEADER: usize = 5;

/// SEAM-07 §3.3 "Client bytes before the handshake completes" (0.4, nv-stx's ruling of 5 November 2026): what a
/// client may send before rustls reports the handshake complete. It is derived from the cap, never a second
/// literal: two ClientHellos at the cap (a HelloRetryRequest's second one included), each with its handshake
/// header, plus 1,024 bytes for record headers, the ChangeCipherSpec and the client Finished. 33,800 today.
pub(crate) const HANDSHAKE_BYTES_MAX: usize = 2 * (CLIENT_HELLO_MAX as usize + 4) + 1_024;

/// SEAM-07 §3.3 "Encrypted client bytes before the handshake completes" (0.4, (A′)): `tls.s3` asks for no client
/// certificate (nv-stx-net `tls::server_config`, `with_no_client_auth`), so a client's encrypted handshake flight is
/// its Finished alone: 74 bytes as a TLS 1.3 record with SHA-384 (5 + 4 + 48 + 1 + 16). 1,024 leaves room for record
/// padding and a split record.
pub(crate) const ENCRYPTED_BEFORE_DONE_MAX: usize = 1_024;

/// TLS record type `application_data`: every encrypted TLS 1.3 record's outer type.
const CONTENT_APPLICATION_DATA: u8 = 23;

/// The read error that refuses a connection before the handshake completes: rustls and tokio-rustls pass it through
/// unchanged.
#[derive(Debug)]
pub(crate) struct HandshakeRefused(pub(crate) HelloRefusal);

impl core::fmt::Display for HandshakeRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "handshake refused: {}", self.0.label())
    }
}

impl std::error::Error for HandshakeRefused {}

/// The refusal `e` carries, when it is a [`HandshakeRefused`] read error.
pub(crate) fn handshake_refusal(e: &io::Error) -> Option<HelloRefusal> {
    e.get_ref()
        .and_then(|i| i.downcast_ref::<HandshakeRefused>())
        .map(|r| r.0)
}

/// The handshake-phase bounds, kept at record granularity: rustls is never handed a byte past the record it is
/// reading, so whatever the client sends after its Finished stays in the socket until the handshake is complete, and
/// a refusal is decided before rustls is handed the bytes it concerns. Three bounds of their own (SEAM-07 §3.3):
/// - every byte before completion, [`HANDSHAKE_BYTES_MAX`] (`handshake_bytes`);
/// - every plaintext handshake message (the first ClientHello and the one after a HelloRetryRequest) declares at most
///   [`CLIENT_HELLO_MAX`] (`client_hello_too_long`);
/// - encrypted records, [`ENCRYPTED_BEFORE_DONE_MAX`] in all (`handshake_bytes`).
///
/// With the last two, no single handshake message rustls joins exceeds the cap plus its header. A fourth bound
/// (SEAM-07 §3.3 "rustls receive-buffer use before the SigV4 verdict", 0.5) keeps what rustls holds at once below
/// [`HELD_BELOW`], decided on each record header ([`HeldBytes`], `handshake_bytes`), so its receive buffer stays in the
/// 32 KiB class whatever the framing.
struct Budget {
    /// The held-bytes tracker, handed over to the head phase at [`Replay::handshake_done`].
    held: HeldBytes,
    /// The current header is charged: a record's header is charged once, at its first byte, never again on a
    /// re-poll after the inner stream returned `Pending`.
    header_charged: bool,
    /// The lb has seen its server write a type-23 record (the encrypted flight): rustls has its handshake decrypter.
    server_encrypted: bool,
    /// The server's current output record header, as far as it has been written.
    out_header: [u8; RECORD_HEADER],
    out_at: usize,
    /// Bytes of the server's current output record body still to be written.
    out_body_left: usize,
    /// Bytes the client may still send.
    left: usize,
    /// Encrypted record bytes the client may still send.
    encrypted_left: usize,
    /// The refusal decided, if any: every later read fails with it.
    refused: Option<HelloRefusal>,
    /// An encrypted record (the client Finished) has just been handed on whole: the next read yields once, so
    /// tokio-rustls's read loop (which reads while rustls wants to, past the handshake's end) stops there, and
    /// `accept` returns before rustls is handed a byte of a request pipelined after the Finished.
    yield_next: bool,
    /// The current record header, as far as it has been read.
    header: [u8; RECORD_HEADER],
    header_at: usize,
    /// Bytes of the current record's body still to come (meaningful once the header is complete).
    body_left: usize,
    /// The current plaintext handshake message's header, as far as it has been read, across records.
    message: [u8; 4],
    message_at: usize,
    /// Bytes of the current plaintext handshake message's body still to come.
    message_left: usize,
}

impl Budget {
    fn new(held_below: usize) -> Self {
        Self {
            held: HeldBytes::handshake(held_below),
            header_charged: false,
            server_encrypted: false,
            out_header: [0; RECORD_HEADER],
            out_at: 0,
            out_body_left: 0,
            left: HANDSHAKE_BYTES_MAX,
            encrypted_left: ENCRYPTED_BEFORE_DONE_MAX,
            refused: None,
            yield_next: false,
            header: [0; RECORD_HEADER],
            header_at: 0,
            body_left: 0,
            message: [0; 4],
            message_at: 0,
            message_left: 0,
        }
    }

    /// The most bytes rustls may be handed now (the rest of the current header or body, within the budget), or the
    /// refusal. A record's header is charged to the held-bytes tracker here, before rustls is handed any of it.
    fn want(&mut self) -> Result<usize, HelloRefusal> {
        if let Some(r) = self.refused {
            return Err(r);
        }
        let segment = if self.header_at < RECORD_HEADER {
            RECORD_HEADER.saturating_sub(self.header_at)
        } else {
            self.body_left
        };
        let n = match segment.min(self.left) {
            0 => return Err(HelloRefusal::HandshakeBytes),
            n => n,
        };
        if self.header_at == 0 && !self.header_charged {
            // SEAM-07 INV-S3-07: §3.3 "rustls receive-buffer use before the SigV4 verdict" (0.5): the header is
            // charged before rustls is handed it
            if let Err(r) = self.held.admit_header() {
                self.refuse(r);
                return Err(r);
            }
            self.header_charged = true;
        }
        Ok(n)
    }

    /// Follows the server's own output records over `bytes`, which the inner stream accepted, until the first
    /// type-23 header: from then on rustls has its handshake decrypter (it installs it in the same step that queues
    /// the encrypted flight). It reads only the lb's own output, never a client byte.
    fn wrote(&mut self, bytes: &[u8]) {
        held::note_observed(bytes.len());
        let mut rest = bytes;
        while !rest.is_empty() && !self.server_encrypted {
            if self.out_at < RECORD_HEADER {
                let n = RECORD_HEADER.saturating_sub(self.out_at).min(rest.len());
                let (head, tail) = rest.split_at(n);
                if let Some(dst) = self
                    .out_header
                    .get_mut(self.out_at..self.out_at.saturating_add(n))
                {
                    dst.copy_from_slice(head);
                }
                self.out_at = self.out_at.saturating_add(n);
                rest = tail;
                if self.out_at == RECORD_HEADER {
                    let [ty, _, _, l0, l1] = self.out_header;
                    // SEAM-07 INV-S3-07: from the server's first encrypted record on, a handshake record no longer
                    // arms the held-bytes reset
                    if ty == CONTENT_APPLICATION_DATA {
                        self.server_encrypted = true;
                    }
                    self.out_body_left = usize::from(u16::from_be_bytes([l0, l1]));
                    if self.out_body_left == 0 {
                        self.out_at = 0;
                    }
                }
            } else {
                let n = self.out_body_left.min(rest.len());
                self.out_body_left = self.out_body_left.saturating_sub(n);
                rest = rest.get(n..).unwrap_or_default();
                if self.out_body_left == 0 {
                    self.out_at = 0;
                }
            }
        }
    }

    fn refuse(&mut self, r: HelloRefusal) {
        self.refused.get_or_insert(r);
    }

    /// The type of the current (or last) record.
    fn record_type(&self) -> u8 {
        self.header.first().copied().unwrap_or_default()
    }

    /// The current record has been handed on whole.
    fn record_done(&mut self) {
        let ty = self.record_type();
        if ty == CONTENT_APPLICATION_DATA {
            self.yield_next = true;
        }
        let message_open = self.message_at != 0 || self.message_left != 0;
        self.held
            .record_end(ty, message_open, self.server_encrypted);
        self.header_at = 0;
        self.header_charged = false;
    }

    /// Accounts for `bytes`, which are never more than [`Budget::want`].
    fn consumed(&mut self, bytes: &[u8]) {
        self.left = self.left.saturating_sub(bytes.len());
        let mut rest = bytes;
        while !rest.is_empty() {
            if self.header_at < RECORD_HEADER {
                let n = RECORD_HEADER.saturating_sub(self.header_at).min(rest.len());
                let (head, tail) = rest.split_at(n);
                if let Some(dst) = self
                    .header
                    .get_mut(self.header_at..self.header_at.saturating_add(n))
                {
                    dst.copy_from_slice(head);
                }
                self.header_at = self.header_at.saturating_add(n);
                rest = tail;
                if self.header_at == RECORD_HEADER {
                    let [ty, _, _, l0, l1] = self.header;
                    self.body_left = usize::from(u16::from_be_bytes([l0, l1]));
                    // SEAM-07 INV-S3-07: §3.3 "Encrypted client bytes before the handshake completes", decided on the
                    // header, before rustls is handed the record's body
                    if ty == CONTENT_APPLICATION_DATA {
                        match self.encrypted_left.checked_sub(self.body_left) {
                            Some(l) => self.encrypted_left = l,
                            None => self.refuse(HelloRefusal::HandshakeBytes),
                        }
                    }
                    // SEAM-07 INV-S3-07: §3.3 "rustls receive-buffer use before the SigV4 verdict" (0.5): the body is
                    // charged on its header, before rustls is handed any of it
                    if let Err(r) = self.held.admit_body(self.body_left) {
                        self.refuse(r);
                    }
                    if self.body_left == 0 {
                        self.record_done();
                    }
                }
            } else {
                let n = self.body_left.min(rest.len());
                let (body, tail) = rest.split_at(n);
                if self.header.first() == Some(&CONTENT_HANDSHAKE) {
                    self.handshake_bytes(body);
                }
                self.body_left = self.body_left.saturating_sub(n);
                rest = tail;
                if self.body_left == 0 {
                    self.record_done();
                }
            }
        }
    }

    /// Follows the plaintext handshake messages across records and refuses one that declares more than the cap.
    fn handshake_bytes(&mut self, body: &[u8]) {
        let mut rest = body;
        while !rest.is_empty() {
            if self.message_at < self.message.len() {
                let n = self
                    .message
                    .len()
                    .saturating_sub(self.message_at)
                    .min(rest.len());
                let (head, tail) = rest.split_at(n);
                if let Some(dst) = self
                    .message
                    .get_mut(self.message_at..self.message_at.saturating_add(n))
                {
                    dst.copy_from_slice(head);
                }
                self.message_at = self.message_at.saturating_add(n);
                rest = tail;
                if self.message_at == self.message.len() {
                    let [_, hl0, hl1, hl2] = self.message;
                    let declared = u32::from_be_bytes([0, hl0, hl1, hl2]);
                    // SEAM-07 INV-S3-07: §3.3 "ClientHello declared length" holds for every plaintext handshake
                    // message, the ClientHello after a HelloRetryRequest included
                    if declared > CLIENT_HELLO_MAX {
                        self.refuse(HelloRefusal::TooLong);
                    }
                    self.message_left = usize::try_from(declared).unwrap_or(usize::MAX);
                    if self.message_left == 0 {
                        self.message_at = 0;
                    }
                }
            } else {
                let n = self.message_left.min(rest.len());
                self.message_left = self.message_left.saturating_sub(n);
                rest = rest.get(n..).unwrap_or_default();
                if self.message_left == 0 {
                    self.message_at = 0;
                }
            }
        }
    }
}

/// The head phase (SEAM-07 §3.3, 0.5): from the end of the handshake until the head is read, rustls is handed at
/// most the rest of the record it is reading, as in the handshake phase ([`Budget::want`]), and every byte is charged
/// to [`HeldBytes`].
struct HeadPhase {
    held: HeldBytes,
    /// The refusal decided, if any: every later read fails with it.
    refused: Option<HelloRefusal>,
    /// The current record header, as far as it has been read.
    header: [u8; RECORD_HEADER],
    header_at: usize,
    /// The current header is charged: a record's header is charged once, at its first byte, never again on a
    /// re-poll after the inner stream returned `Pending`.
    header_charged: bool,
    /// Bytes of the current record's body still to come (meaningful once the header is complete).
    body_left: usize,
    /// Bytes passed through uncharged while open ([`HeadPhase::follow`]): the tracker resumes at re-entry.
    followed: bool,
}

impl HeadPhase {
    /// The head phase after `b`'s handshake phase: the same tracker, handed over (never re-created), and the same
    /// record cursor.
    fn after(b: Budget) -> Self {
        let mut held = b.held;
        held.handed_over();
        Self {
            held,
            refused: None,
            header: b.header,
            header_at: b.header_at,
            header_charged: b.header_charged,
            body_left: b.body_left,
            followed: false,
        }
    }

    /// (keep-alive) Follows the record framing of `bytes` passed through while open (a request body), charging
    /// nothing: they are read after the head, by a request that is being served. The cursor stays at the true record
    /// position, so the next head re-enters at an exact boundary ([`HeadPhase::resume`]).
    fn follow(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            self.followed = true;
            if self.header_at < RECORD_HEADER {
                // a record's header counts as charged from its first byte, as in `consumed`
                self.header_charged = true;
                let n = RECORD_HEADER.saturating_sub(self.header_at).min(rest.len());
                let (head, tail) = rest.split_at(n);
                if let Some(dst) = self
                    .header
                    .get_mut(self.header_at..self.header_at.saturating_add(n))
                {
                    dst.copy_from_slice(head);
                }
                self.header_at = self.header_at.saturating_add(n);
                rest = tail;
                if self.header_at == RECORD_HEADER {
                    let [_, _, _, l0, l1] = self.header;
                    self.body_left = usize::from(u16::from_be_bytes([l0, l1]));
                    if self.body_left == 0 {
                        self.record_done();
                    }
                }
            } else {
                let n = self.body_left.min(rest.len());
                self.body_left = self.body_left.saturating_sub(n);
                rest = rest.get(n..).unwrap_or_default();
                if self.body_left == 0 {
                    self.record_done();
                }
            }
        }
    }

    /// (keep-alive) Re-enters after [`HeadPhase::follow`]: the tracker resumes with the record in progress charged
    /// whole, or the refusal is decided and every later read fails with it.
    fn resume(&mut self) {
        if !core::mem::take(&mut self.followed) {
            return;
        }
        let record = if self.header_at == 0 {
            0
        } else if self.header_at < RECORD_HEADER {
            RECORD_HEADER
        } else {
            let [_, _, _, l0, l1] = self.header;
            RECORD_HEADER.saturating_add(usize::from(u16::from_be_bytes([l0, l1])))
        };
        if let Err(r) = self.held.resume(record) {
            self.refused.get_or_insert(r);
        }
    }

    /// Starts a read: the most bytes rustls may be handed now (the rest of the current header or body), or the
    /// refusal.
    fn want(&mut self) -> Result<usize, HelloRefusal> {
        if let Some(r) = self.refused {
            return Err(r);
        }
        if self.header_at == 0 && !self.header_charged {
            self.charge_header()?;
        }
        Ok(if self.header_at < RECORD_HEADER {
            RECORD_HEADER.saturating_sub(self.header_at)
        } else {
            self.body_left
        })
    }

    fn charge_header(&mut self) -> Result<(), HelloRefusal> {
        if let Err(r) = self.held.admit_header() {
            self.refused.get_or_insert(r);
            return Err(r);
        }
        self.header_charged = true;
        Ok(())
    }

    fn record_done(&mut self) {
        self.header_at = 0;
        self.header_charged = false;
    }

    /// Accounts for `bytes`, which are never more than [`HeadPhase::want`].
    fn consumed(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() && self.refused.is_none() {
            if self.header_at == 0 && !self.header_charged && self.charge_header().is_err() {
                return;
            }
            if self.header_at < RECORD_HEADER {
                let n = RECORD_HEADER.saturating_sub(self.header_at).min(rest.len());
                let (head, tail) = rest.split_at(n);
                if let Some(dst) = self
                    .header
                    .get_mut(self.header_at..self.header_at.saturating_add(n))
                {
                    dst.copy_from_slice(head);
                }
                self.header_at = self.header_at.saturating_add(n);
                rest = tail;
                if self.header_at == RECORD_HEADER {
                    let [_, _, _, l0, l1] = self.header;
                    self.body_left = usize::from(u16::from_be_bytes([l0, l1]));
                    // SEAM-07 INV-S3-07: the body is charged on its header, before rustls is handed any of it
                    if let Err(r) = self.held.admit_body(self.body_left) {
                        self.refused.get_or_insert(r);
                    }
                    if self.body_left == 0 {
                        self.record_done();
                    }
                }
            } else {
                let n = self.body_left.min(rest.len());
                self.body_left = self.body_left.saturating_sub(n);
                rest = rest.get(n..).unwrap_or_default();
                if self.body_left == 0 {
                    self.record_done();
                }
            }
        }
    }
}

/// Where a [`Replay`] is.
enum Phase {
    /// Until rustls reports the handshake complete: the handshake-phase budget.
    Handshake(Budget),
    /// Until the head is read: record-granular reads, within the held-bytes bound.
    Head(HeadPhase),
    /// After the head: a pass-through. (P5-3d-2) The head phase is kept, paused, with its tracker and record cursor,
    /// so a keep-alive connection's next head re-enters it ([`Replay::head_again`]). A read while open (a request
    /// body) is followed by the cursor, uncharged ([`HeadPhase::follow`]); `None` only transiently, while the phase is
    /// swapped.
    Open(Option<HeadPhase>),
}

impl Phase {
    /// A read starts: the tracker's reset is due iff it starts a record whose header is not yet charged.
    fn begin_read(&mut self) {
        match self {
            // SEAM-07 INV-S3-07: rustls processed every record handed before this read (each read_tls is followed by
            // process_new_packets), so an armed reset at a record boundary is exact
            Phase::Handshake(b) => b.held.begin_read(b.header_at == 0 && !b.header_charged),
            Phase::Head(h) => h.held.begin_read(h.header_at == 0 && !h.header_charged),
            Phase::Open(_) => {}
        }
    }

    /// Accounts for `bytes` handed to rustls.
    fn consumed(&mut self, bytes: &[u8]) {
        match self {
            Phase::Handshake(b) => {
                b.consumed(bytes);
                held::note_handshake_read(bytes.len(), b.record_type(), b.server_encrypted);
            }
            Phase::Head(h) => {
                h.consumed(bytes);
                held::note_read(bytes.len());
            }
            Phase::Open(Some(h)) => h.follow(bytes),
            Phase::Open(None) => {}
        }
    }
}

/// A stream that yields the checked prefix first, unchanged, then reads from `inner`: within the handshake-phase
/// budget until [`Replay::handshake_done`], then within the head-phase held-bytes bound until [`Replay::head_done`].
/// The held-bytes bound (SEAM-07 §3.3, 0.5) holds across both phases with one tracker. Writes go straight to `inner`.
pub(crate) struct Replay<S> {
    prefix: [u8; PREFIX_LEN],
    at: usize,
    phase: Phase,
    inner: S,
}

impl<S> Replay<S> {
    /// Replays `prefix` before `inner`'s bytes, with the handshake-phase budget open and the held-bytes bound at
    /// [`HELD_BELOW`].
    pub(crate) fn new(prefix: [u8; PREFIX_LEN], inner: S) -> Self {
        held::note_connection();
        Self {
            prefix,
            at: 0,
            phase: Phase::Handshake(Budget::new(HELD_BELOW)),
            inner,
        }
    }

    /// Sets the held-bytes bound of both phases (`Limits::held_below`; the wiring tests lower it). Called before the
    /// first read: it starts the tracker afresh. The bound lives in the tracker only (#683 review LOW: no second copy
    /// that nothing reads).
    pub(crate) fn held_below(mut self, below: usize) -> Self {
        if let Phase::Handshake(b) = &mut self.phase {
            b.held = HeldBytes::handshake(below);
        }
        self
    }

    /// Ends the handshake-phase budget and starts the head phase: called once rustls reports the handshake complete.
    /// The tracker is handed over with what it holds; it is never reset here.
    pub(crate) fn handshake_done(&mut self) {
        let head = match core::mem::replace(&mut self.phase, Phase::Open(None)) {
            Phase::Handshake(b) => {
                let server_encrypted = b.server_encrypted;
                let head = HeadPhase::after(b);
                held::note_head_phase(&head.held, server_encrypted);
                head
            }
            Phase::Head(h) => h,
            Phase::Open(paused) => {
                // `Open` is the state `head_done` sets; a call after it is a caller bug. It stays `Open`: the tracker
                // is never re-created.
                debug_assert!(false, "handshake_done after head_done");
                self.phase = Phase::Open(paused);
                return;
            }
        };
        self.phase = Phase::Head(head);
    }

    /// Ends the head phase: called once the head is read. From then on reads pass straight through, and the head
    /// phase waits, paused, for [`Replay::head_again`].
    pub(crate) fn head_done(&mut self) {
        self.phase = match core::mem::replace(&mut self.phase, Phase::Open(None)) {
            Phase::Head(h) => Phase::Open(Some(h)),
            other => other,
        };
    }

    /// (P5-3d-2) Re-enters the head phase before a keep-alive connection's next head: the same tracker, with what it
    /// holds, and the same record cursor (SEAM-07 §3.3 "rustls receive-buffer use before the SigV4 verdict", 0.5:
    /// every head read is pre-authentication); after a body passed through, the tracker resumes ([`HeadPhase::resume`]).
    /// `false` when no head phase can be re-entered (still in the handshake): the caller then reads no further head and
    /// closes.
    #[cfg_attr(
        not(feature = "provider-cp-021"),
        allow(
            dead_code,
            reason = "only the S3 front end's keep-alive loop reads a second head"
        )
    )]
    pub(crate) fn head_again(&mut self) -> bool {
        match core::mem::replace(&mut self.phase, Phase::Open(None)) {
            // SEAM-07 INV-S3-07: the bound holds for every head of a connection, never only the first
            Phase::Open(Some(mut h)) | Phase::Head(mut h) => {
                // SEAM-07 INV-S3-07: after a body passed through, the tracker resumes with the record in progress
                // charged whole; a record that alone reaches the bound refuses the next head
                h.resume();
                self.phase = Phase::Head(h);
                true
            }
            other => {
                self.phase = other;
                false
            }
        }
    }

    /// `n` plaintext bytes were taken from rustls during the head read.
    pub(crate) fn plaintext_returned(&mut self, n: usize) {
        if let Phase::Head(h) = &mut self.phase {
            h.held.plaintext_returned(n);
        }
    }

    /// The inner stream. Any prefix bytes not yet read are dropped.
    pub(crate) fn into_inner(self) -> S {
        self.inner
    }

    /// The inner stream, borrowed (operator q44 R-C: the kTLS socket options are set on it).
    pub(crate) fn get_ref(&self) -> &S {
        &self.inner
    }

    /// (operator q44 R-C) rustls has been handed every byte of every record it was given and no byte of the next: the
    /// prefix is replayed whole and the record cursor sits between records. Only then may the kernel's TLS take over
    /// the socket's read side with no byte decrypted twice or lost.
    pub(crate) fn at_record_boundary(&self) -> bool {
        self.at >= PREFIX_LEN
            && match &self.phase {
                Phase::Handshake(b) => b.header_at == 0,
                Phase::Head(h) | Phase::Open(Some(h)) => h.header_at == 0,
                Phase::Open(None) => false,
            }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Replay<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.phase.begin_read();
        if let Phase::Handshake(b) = &mut this.phase
            && b.yield_next
        {
            b.yield_next = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let limit = match &mut this.phase {
            // SEAM-07 INV-S3-07: what rustls may join before the handshake completes is bounded by §3.3 "Client bytes
            // before the handshake completes" (a second ClientHello after a HelloRetryRequest, the second flight) and
            // what it holds at once by "rustls receive-buffer use before the SigV4 verdict" (0.5)
            Phase::Handshake(b) => match b.want() {
                Err(r) => return Poll::Ready(Err(io::Error::other(HandshakeRefused(r)))),
                Ok(w) => w.min(buf.remaining()),
            },
            // SEAM-07 INV-S3-07: during the head read rustls is handed at most the rest of its record, within §3.3
            // "rustls receive-buffer use before the SigV4 verdict" (0.5)
            Phase::Head(h) => match h.want() {
                Err(r) => return Poll::Ready(Err(io::Error::other(HandshakeRefused(r)))),
                Ok(w) => w.min(buf.remaining()),
            },
            Phase::Open(_) => buf.remaining(),
        };
        let rest = this.prefix.get(this.at..).unwrap_or_default();
        if !rest.is_empty() {
            let chunk = rest.get(..rest.len().min(limit)).unwrap_or_default();
            buf.put_slice(chunk);
            this.at = this.at.saturating_add(chunk.len());
            this.phase.consumed(chunk);
            return Poll::Ready(Ok(()));
        }
        if let Phase::Open(_) = &this.phase {
            // a pass-through read (a request body): the paused head phase follows its record framing, uncharged, so a
            // keep-alive connection's next head re-enters at an exact record boundary
            let before = buf.filled().len();
            let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
            if let Poll::Ready(Ok(())) = polled {
                this.phase
                    .consumed(buf.filled().get(before..).unwrap_or_default());
            }
            return polled;
        }
        let dst = buf.initialize_unfilled_to(limit);
        let mut sub = ReadBuf::new(dst);
        match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let n = sub.filled().len();
        this.phase.consumed(sub.filled());
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Replay<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let (Phase::Handshake(b), Poll::Ready(Ok(n))) = (&mut this.phase, &r) {
            b.wrote(buf.get(..*n).unwrap_or_default());
            held::note_write(buf.len(), *n);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let r = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let (Phase::Handshake(b), Poll::Ready(Ok(n))) = (&mut this.phase, &r) {
            // only the bytes the inner stream accepted, slice by slice up to `n`
            let mut accepted = *n;
            for s in bufs {
                if accepted == 0 {
                    break;
                }
                let k = s.len().min(accepted);
                b.wrote(s.get(..k).unwrap_or_default());
                accepted = accepted.saturating_sub(k);
            }
            let offered = bufs.iter().fold(0usize, |a, s| a.saturating_add(s.len()));
            held::note_write(offered, *n);
        }
        r
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// The TLS stack's side of a connection, for the SEAM-07 §3.3 per-owner measurement.
///
/// Every call into rustls goes through it: the accept future's polls, the stream's reads, writes and shutdown, and
/// the drops of both. In the lb's unit tests, those calls are charged to the attributed side of
/// `nv_stx_alloc_count` (SEAM-01 0.59). In every other build it only calls through.
///
/// The value is boxed on the TLS side, so rustls's connection struct (about 1.2 KiB inline) is the TLS stack's
/// allocation and not part of the lb's connection future (SEAM-07 §3.3 "Pre-auth memory per connection, lb-owned").
pub(crate) struct TlsSide<T>(Option<Box<T>>);

/// Runs `f` on the TLS stack's side.
pub(crate) fn tls_side<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(test)]
    {
        nv_stx_alloc_count::attribute(f)
    }
    #[cfg(not(test))]
    {
        f()
    }
}

impl<T> TlsSide<T> {
    /// Boxes `t`, which was built on the TLS side, on the TLS side.
    pub(crate) fn new(t: T) -> Self {
        Self(Some(tls_side(move || Box::new(t))))
    }

    fn inner(&mut self) -> io::Result<&mut T> {
        self.0
            .as_deref_mut()
            .ok_or_else(|| io::Error::other("the TLS side was taken"))
    }

    /// The wrapped value, for calls that allocate nothing (`get_mut`, `set_buffer_limit`).
    pub(crate) fn get_mut(&mut self) -> Option<&mut T> {
        self.0.as_deref_mut()
    }

    /// Takes the wrapped value and runs `f` on it on the TLS side: the box is freed there, `f` takes the value
    /// apart, and every part it does not return is dropped there.
    pub(crate) fn take<R>(mut self, f: impl FnOnce(T) -> R) -> Option<R> {
        let b = self.0.take()?;
        Some(tls_side(move || f(*b)))
    }
}

impl<T> Drop for TlsSide<T> {
    fn drop(&mut self) {
        if let Some(t) = self.0.take() {
            tls_side(move || drop(t));
        }
    }
}

impl<F: Future + Unpin> Future for TlsSide<F> {
    type Output = Option<F::Output>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.0.as_deref_mut() {
            Some(f) => tls_side(|| Pin::new(f).poll(cx)).map(Some),
            None => Poll::Ready(None),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsSide<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.inner()?;
        tls_side(|| Pin::new(s).poll_read(cx, buf))
    }
}

/// The head read takes rustls's plaintext one chunk at a time (`poll_fill_buf`, `consume`), so the head phase learns
/// of every plaintext take before rustls reads again (`respond::HeadSource`).
impl<S: AsyncBufRead + Unpin> AsyncBufRead for TlsSide<S> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let s = Pin::into_inner(self).inner()?;
        tls_side(|| Pin::new(s).poll_fill_buf(cx))
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        if let Some(s) = Pin::into_inner(self).0.as_deref_mut() {
            tls_side(|| Pin::new(s).consume(amt));
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsSide<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.inner()?;
        tls_side(|| Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.inner()?;
        tls_side(|| Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.inner()?;
        tls_side(|| Pin::new(s).poll_shutdown(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(ty: u8, ver: u16, rec: u16, hs: u8, len: u32) -> [u8; PREFIX_LEN] {
        let [v0, v1] = ver.to_be_bytes();
        let [l0, l1] = rec.to_be_bytes();
        let [_, hl0, hl1, hl2] = len.to_be_bytes();
        [ty, v0, v1, l0, l1, hs, hl0, hl1, hl2]
    }

    /// PRESERVE: a ClientHello of up to 16,384 declared bytes in record versions 0x0301-0x0303 passes. DENY: each
    /// check refuses on its own, in order, and 16,385 is one byte over.
    #[test]
    fn each_check_refuses_alone() {
        for v in [0x0301, 0x0302, 0x0303] {
            assert_eq!(check(&prefix(22, v, 512, 1, 508)), Ok(()));
        }
        assert_eq!(check(&prefix(22, 0x0301, 4, 1, CLIENT_HELLO_MAX)), Ok(()));
        let deny = [
            (prefix(23, 0x0303, 512, 1, 508), HelloRefusal::NotHandshake),
            (prefix(21, 0x0303, 2, 2, 0), HelloRefusal::NotHandshake),
            (prefix(22, 0x0300, 512, 1, 508), HelloRefusal::RecordVersion),
            (prefix(22, 0x0304, 512, 1, 508), HelloRefusal::RecordVersion),
            (prefix(22, 0x0303, 3, 1, 508), HelloRefusal::SplitHeader),
            (prefix(22, 0x0303, 0, 1, 508), HelloRefusal::SplitHeader),
            (
                prefix(22, 0x0303, 512, 2, 508),
                HelloRefusal::NotClientHello,
            ),
            (
                prefix(22, 0x0303, 512, 1, CLIENT_HELLO_MAX + 1),
                HelloRefusal::TooLong,
            ),
            (prefix(22, 0x0301, 16_384, 1, 0xfff0), HelloRefusal::TooLong),
            // the order: a non-handshake record is refused as such even with a too-long length
            (
                prefix(23, 0x0300, 0, 2, 0xff_ffff),
                HelloRefusal::NotHandshake,
            ),
        ];
        for (p, want) in deny {
            assert_eq!(check(&p), Err(want), "{p:02x?}");
        }
    }

    /// PRESERVE: the prefix comes back first and unchanged, then the inner bytes, even through a 1-byte buffer.
    #[test]
    fn replay_yields_the_prefix_then_the_stream() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("harness: runtime");
        let p = prefix(22, 0x0301, 512, 1, 508);
        let inner: &[u8] = b"rest";
        let mut r = Replay::new(p, inner);
        let mut got = Vec::new();
        rt.block_on(async {
            use tokio::io::AsyncReadExt as _;
            let mut one = [0u8; 1];
            for _ in 0..3 {
                let n = r.read(&mut one).await.expect("read");
                got.extend_from_slice(one.get(..n).unwrap_or_default());
            }
            r.read_to_end(&mut got).await.expect("read");
        });
        let mut want = p.to_vec();
        want.extend_from_slice(b"rest");
        assert_eq!(got, want);
    }

    /// The budget is the cap's formula (nv-stx's condition 1): 2 × (16,384 + 4) + 1,024.
    #[test]
    fn the_handshake_budget_follows_the_cap() {
        assert_eq!(HANDSHAKE_BYTES_MAX, 33_800);
        assert_eq!(
            HANDSHAKE_BYTES_MAX,
            2 * (CLIENT_HELLO_MAX as usize + 4) + 1_024
        );
    }

    /// A record of `body` bytes. A handshake record carries one whole handshake message (a ClientHello declaring
    /// `body - 4`); any other carries filler.
    fn record(ty: u8, body: usize) -> Vec<u8> {
        let mut r = vec![ty, 0x03, 0x03];
        r.extend_from_slice(&u16::try_from(body).expect("len").to_be_bytes());
        if ty == CONTENT_HANDSHAKE {
            let [_, a, b, c] = u32::try_from(body - 4).expect("len").to_be_bytes();
            r.extend_from_slice(&[CLIENT_HELLO, a, b, c]);
        }
        r.resize(RECORD_HEADER + body, 0x41);
        r
    }

    /// Plaintext handshake records carrying one message declaring `declared` bytes, split into `parts` records
    /// (the message header itself split across the first two when `split_header`).
    fn message(declared: u32, parts: usize, split_header: bool) -> Vec<u8> {
        let [_, a, b, c] = declared.to_be_bytes();
        let mut m = vec![CLIENT_HELLO, a, b, c];
        m.resize(4 + declared as usize, 0x42);
        let mut sizes = vec![m.len() / parts; parts];
        if let Some(last) = sizes.last_mut() {
            *last += m.len() % parts;
        }
        if split_header {
            sizes[0] = 2;
            sizes[1] = m.len() - 2 - sizes[2..].iter().sum::<usize>();
        }
        let mut out = Vec::new();
        let mut at = 0;
        for s in sizes {
            out.extend_from_slice(&[CONTENT_HANDSHAKE, 0x03, 0x03]);
            out.extend_from_slice(&u16::try_from(s).expect("len").to_be_bytes());
            out.extend_from_slice(&m[at..at + s]);
            at += s;
        }
        out
    }

    fn refusal(err: &Option<io::Error>) -> Option<HelloRefusal> {
        err.as_ref().and_then(handshake_refusal)
    }

    /// (A′) both bounds, both halves, at their edges:
    /// - a plaintext handshake message after the first (the ClientHello after a HelloRetryRequest) declaring the cap
    ///   passes, split across records and with its header split; one declaring the cap + 1 is refused
    ///   `client_hello_too_long` in the read after its header, so rustls holds at most that one record of it;
    /// - encrypted records of 1,024 bytes in all pass (a Finished, padded); one more encrypted byte is refused
    ///   `handshake_bytes` on the record's header, before rustls is handed its body.
    #[test]
    fn each_per_message_bound_refuses_one_over_and_passes_its_edge() {
        let first = record(CONTENT_HANDSHAKE, 300);
        let p: [u8; PREFIX_LEN] = first.get(..PREFIX_LEN).expect("p").try_into().expect("p");
        let run = |after: Vec<u8>| {
            let mut tail = first.get(PREFIX_LEN..).expect("rest").to_vec();
            tail.extend(after);
            let mut r = Replay::new(p, tail.as_slice());
            let (got, err) = drain(&mut r, 64 * 1024);
            (got.len(), refusal(&err), err)
        };
        let base = first.len();
        for (split, parts) in [(false, 1), (false, 3), (true, 3)] {
            let m = message(CLIENT_HELLO_MAX, parts, split);
            let (n, r, err) = run(m.clone());
            assert_eq!(
                (n, r),
                (base + m.len(), None),
                "the cap passes ({parts}, {split}): {err:?}"
            );
            let m = message(CLIENT_HELLO_MAX + 1, parts, split);
            let (n, r, _) = run(m.clone());
            assert_eq!(
                r,
                Some(HelloRefusal::TooLong),
                "the cap + 1 ({parts}, {split})"
            );
            // handed on: up to the end of the record in which the message header completes, and nothing after
            let len = CLIENT_HELLO_MAX as usize + 1 + 4;
            let (whole, last) = (len / parts, len / parts + len % parts);
            let header_record_end = match (parts, split) {
                (1, _) => m.len(),
                (_, false) => RECORD_HEADER + whole,
                // the 2-byte record, then the second, which holds the rest but the last record's share
                (_, true) => RECORD_HEADER + 2 + RECORD_HEADER + (len - 2 - last),
            };
            assert_eq!(
                n,
                base + header_record_end,
                "({parts}, {split}): stopped after its header's record"
            );
        }
        // encrypted: 1,024 in two records passes; a third record of 1 byte is refused before its body
        let enc = [
            record(CONTENT_APPLICATION_DATA, 74),
            record(CONTENT_APPLICATION_DATA, 950),
        ]
        .concat();
        let (n, r, err) = run(enc.clone());
        assert_eq!((n, r), (base + enc.len(), None), "{err:?}");
        let over = [enc.clone(), record(CONTENT_APPLICATION_DATA, 1)].concat();
        let (n, r, _) = run(over);
        assert_eq!(r, Some(HelloRefusal::HandshakeBytes));
        assert_eq!(
            n,
            base + enc.len() + RECORD_HEADER,
            "the header only, never the body"
        );
        // nv-stx's condition 2: after an encrypted record (the Finished) the next read yields before any byte of the
        // record after it (a pipelined request) is handed on; the read after that goes on (a split Finished)
        let wire = [
            first.clone(),
            record(CONTENT_APPLICATION_DATA, 74),
            record(CONTENT_APPLICATION_DATA, 600),
        ]
        .concat();
        let mut r = Replay::new(p, wire.get(PREFIX_LEN..).expect("rest"));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut handed = 0;
        let mut b = vec![0u8; 64 * 1024];
        let first_pending = loop {
            let mut rb = ReadBuf::new(&mut b);
            match Pin::new(&mut r).poll_read(&mut cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    assert!(
                        n > 0,
                        "EOF with no yield: {handed} bytes handed on, the pipelined record included"
                    );
                    handed += n;
                }
                Poll::Pending => break handed,
                Poll::Ready(Err(e)) => panic!("{e}"),
            }
        };
        assert_eq!(
            first_pending,
            base + RECORD_HEADER + 74,
            "yields right after the Finished"
        );
        r.handshake_done();
        let (rest, err) = drain(&mut r, 64 * 1024);
        assert!(err.is_none());
        assert_eq!(
            rest.len(),
            RECORD_HEADER + 600,
            "the pipelined record, whole, after the handshake"
        );
        // a ChangeCipherSpec is plaintext and never counted as encrypted
        let ccs = [vec![20, 3, 3, 0, 1, 1], enc].concat();
        let (_, r, err) = run(ccs);
        assert_eq!(r, None, "{err:?}");
    }

    /// Reads everything `r` yields with `chunk`-byte reads, and the error that ended it, if any.
    fn drain(r: &mut Replay<&[u8]>, chunk: usize) -> (Vec<u8>, Option<io::Error>) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("harness: runtime");
        rt.block_on(async {
            use tokio::io::AsyncReadExt as _;
            let mut got = Vec::new();
            let mut b = vec![0u8; chunk];
            loop {
                match r.read(&mut b).await {
                    Ok(0) => return (got, None),
                    Ok(n) => got.extend_from_slice(b.get(..n).unwrap_or_default()),
                    Err(e) => return (got, Some(e)),
                }
            }
        })
    }

    /// PRESERVE: exactly the budget passes, and no read crosses a record boundary, so bytes after a record stay
    /// unread; after `handshake_done` the head phase hands on whole records under the held-bytes bound (reads pass
    /// straight through only after `head_done`). DENY: one byte over the budget is refused
    /// `handshake_bytes`, after exactly the budget was handed on.
    #[test]
    fn the_handshake_budget_is_exact_and_record_granular() {
        // plaintext records that fill the budget exactly (each one whole message within the cap)
        let first = record(22, 4 + 500);
        let mut wire = first.clone();
        while wire.len() + RECORD_HEADER + 16_384 <= HANDSHAKE_BYTES_MAX {
            wire.extend(record(22, 16_384));
        }
        let tail = HANDSHAKE_BYTES_MAX - wire.len() - RECORD_HEADER;
        wire.extend(record(22, tail));
        assert_eq!(wire.len(), HANDSHAKE_BYTES_MAX, "harness");
        let prefix: [u8; PREFIX_LEN] = wire.get(..PREFIX_LEN).expect("p").try_into().expect("p");
        let rest = wire.get(PREFIX_LEN..).expect("rest");
        // exactly the budget, read in large chunks: every byte is handed on (a handshake that ends here completes
        // before rustls reads again)
        let mut r = Replay::new(prefix, rest);
        let (got, _) = drain(&mut r, 64 * 1024);
        assert_eq!(got, wire);
        // one byte more: the budget is handed on, never the extra byte, and the next read is refused
        let mut over = rest.to_vec();
        over.push(22);
        let mut r = Replay::new(prefix, over.as_slice());
        let (got, err) = drain(&mut r, 64 * 1024);
        assert_eq!(got, wire);
        assert_eq!(refusal(&err), Some(HelloRefusal::HandshakeBytes), "{err:?}");
        // and a short stream ends in EOF, not a refusal
        let mut r = Replay::new(prefix, rest.get(..100).expect("short"));
        let (got, err) = drain(&mut r, 64 * 1024);
        assert!(err.is_none(), "{err:?}");
        assert_eq!(got.len(), PREFIX_LEN + 100);
        // record granularity: a read never runs past the record it is in, whatever the buffer
        let two = [record(22, 100), record(23, 50)].concat();
        let p2: [u8; PREFIX_LEN] = two.get(..PREFIX_LEN).expect("p").try_into().expect("p");
        let mut r = Replay::new(p2, two.get(PREFIX_LEN..).expect("rest"));
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("harness: runtime");
        let sizes = rt.block_on(async {
            use tokio::io::AsyncReadExt as _;
            let mut sizes = Vec::new();
            let mut b = vec![0u8; 4096];
            loop {
                let n = r.read(&mut b).await.expect("read");
                if n == 0 {
                    return sizes;
                }
                sizes.push(n);
            }
        });
        // record 1's header (5) and the prefix's body bytes (4), the rest of its body (96), record 2's header (5)
        // and body (50)
        assert_eq!(sizes, vec![5, 4, 96, 5, 50]);
        // after the handshake the handshake budget ends and the head phase begins (`handshake_done`): reads stay
        // record-granular under the held-bytes bound, which these two small records are well within, so all of them
        // are handed on
        let mut r = Replay::new(p2, two.get(PREFIX_LEN..).expect("rest"));
        r.handshake_done();
        let (got, err) = drain(&mut r, 4096);
        assert!(err.is_none());
        assert_eq!(got, two);
    }

    /// Reads `head` (record-granular), passes `body` through while open, then re-enters for the next head and drains
    /// the rest: whether it re-entered, what the rest gave and how it ended.
    fn keep_alive_run(
        wire: &[u8],
        head: usize,
        body: usize,
        below: usize,
    ) -> (bool, Vec<u8>, Option<io::Error>) {
        let p: [u8; PREFIX_LEN] = wire.get(..PREFIX_LEN).expect("p").try_into().expect("p");
        let mut r = Replay::new(p, wire.get(PREFIX_LEN..).expect("rest")).held_below(below);
        r.handshake_done();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("harness: runtime");
        rt.block_on(async {
            use tokio::io::AsyncReadExt as _;
            let mut h = vec![0u8; head];
            r.read_exact(&mut h).await.expect("head");
            r.head_done();
            // the body in one large buffer, as the relay reads it: the reads pass through, never record-granular
            let mut b = vec![0u8; body];
            r.read_exact(&mut b).await.expect("body");
        });
        let again = r.head_again();
        let (rest, err) = drain(&mut r, 4096);
        (again, rest, err)
    }

    /// Keep-alive after a request body (D36): reads passed through while open keep the head phase's record cursor, so
    /// the next head re-enters at the true record position, under the held-bytes bound (SEAM-07 INV-S3-07).
    /// PRESERVE: the body ends at a record boundary, or inside a record that fits the bound: the next head is read.
    /// DENY: the body ends inside a record that alone reaches the bound: the next head's first read is refused
    /// `head_held_bytes`, as the head phase refuses such a record.
    #[test]
    fn a_body_read_while_open_keeps_the_cursor_and_the_next_head_stays_bounded() {
        let head = record(23, 200);
        let body = [record(23, 3_000), record(23, 1_000)].concat();
        let next = record(23, 300);
        let wire = [head.as_slice(), &body, &next].concat();
        let (again, rest, err) = keep_alive_run(&wire, head.len(), body.len(), 4_096);
        assert!(again, "PRESERVE: the head phase re-enters after a body");
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            rest, next,
            "PRESERVE: the next head, whole, at a record boundary"
        );

        // the body ends 10 bytes into a record (its header and 5 body bytes): the rest of that record and the next
        let tail = record(23, 2_000);
        let wire = [head.as_slice(), &body, &tail, &next].concat();
        let (again, rest, err) = keep_alive_run(&wire, head.len(), body.len() + 10, 4_096);
        assert!(again);
        assert!(err.is_none(), "{err:?}");
        let mut want = tail.get(10..).expect("tail").to_vec();
        want.extend_from_slice(&next);
        assert_eq!(
            rest, want,
            "PRESERVE: mid-record, charged whole (2,005 < 4,096)"
        );

        let big = record(23, 4_091);
        let wire = [head.as_slice(), &body, &big, &next].concat();
        let (again, rest, err) = keep_alive_run(&wire, head.len(), body.len() + 10, 4_096);
        assert!(again);
        assert!(rest.is_empty(), "DENY: nothing more handed on");
        assert_eq!(refusal(&err), Some(HelloRefusal::HeadHeldBytes), "{err:?}");
    }
}
