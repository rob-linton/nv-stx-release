//! SEAM-16 CT-EXT-87 (fuzz half; SEAM-16 0.22, the #540 follow-up): the host side of an `nvpv/1` session against
//! untrusted provider bytes. The fuzz input is everything the provider sends on a real `UnixStream` pair; the host runs
//! `HostSession::handshake` with a fixed `ProviderExpectation`, then a fixed script of `dispatch` calls (family 1,
//! family 0, family 1) and `shutdown`. Properties, each a panic on violation:
//! - O1: no panic, overflow or out-of-bounds anywhere (built with debug assertions, the `cargo fuzz` default);
//! - O2 (INV-EXT-80): once a dispatch fails after its `DISPATCH` was written (`Interrupted`, `DeadlineExceeded`), the
//!   session is closed and every later dispatch is `Err(Unavailable)`. Since SEAM-16 0.23 such a failure carries the
//!   `DispatchIds` it was sent with and `to_error()` maps it to effect `unknown` with their `ReconcileRef`, never
//!   `none`; an all-zero reconcile ID cannot become a `DispatchIds` at all: `DispatchIds::new` refuses it as
//!   `InvalidRequest`, checked on every input;
//! - O3: every frame the host writes is complete, decodes with `frame::decode_header`, and is a type the frame table
//!   lets the host send (host → provider, or either), on a stream the host may use: session frames on stream 0, each
//!   `DISPATCH` on the next odd stream (1, 3, 5, ...) with the next request ID, the `correlation` derived from the
//!   caller's `ReconcileRef` (the operation ID's 16 big-endian bytes, computed here independently), the caller's
//!   `trace` unchanged and the family it was called with. Exactly one `HELLO_ACK` iff the handshake succeeded, first,
//!   and no `DISPATCH` before it; one `DISPATCH` per call that reached the provider (`Ok`, `Interrupted`,
//!   `DeadlineExceeded`) and none for a call refused before sending;
//! - O4: a differential header decoder written from SEAM-16 §3.19.5's frame table and the `nvwk/1` layout (magic
//!   "NVPV", `frame_version` 1, the sixteen table types, flags within `END_STREAM | BODY_FOLLOWS`, `body_len` within
//!   the caller's cap and never above 1 MiB, `reserved` 0), not from `frame.rs`. It agrees with `decode_header` on
//!   accept or refuse and, on accept, on every field. The table fixes no order among the checks, so on refuse
//!   `decode_header`'s error must be one of the faults the oracle found, never a specific one.
//!
//! Harness: single-threaded. The provider end is written non-blocking (so an input larger than the socket buffer is
//! cut, never a stall), then its write half is shut down before `handshake`, so the host reads end of file after the
//! input and no wait can block. The provider end stays open until the host is done, so no host write meets a closed
//! peer; afterwards the host's frames are read back from it for O3. With `#![no_main]` Rust's start-up does not ignore
//! `SIGPIPE`, and this crate denies `unsafe`, so the harness never lets a write reach a closed peer.
//!
//! Input, session mode: the provider's bytes (at most `MAX_INPUT`); O4 also runs on its first 24 bytes with the
//! `HELLO` cap. Header mode: `[0xFF][rest]` runs O4 alone on `rest` under each cap in `CAPS`. Seeds: `fuzz/seeds.py`
//! (the CT-EXT-89 golden fixtures: a valid `HELLO` + `DISPATCH_RESULT`, `HELLO` + `SESSION_ERROR`, each refused header).
#![no_main]

use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use nv_stx_extension_api::provider_channel::frame::{FrameError, decode_header};
use nv_stx_extension_api::provider_channel::host::{
    ChannelError, DispatchIds, FamilyRef, HostSession, ProviderExpectation, ReconcileRef, Timeouts,
};
use nv_stx_extension_api::provider_channel::proto::Dispatch;
use prost::Message;

/// A `HELLO` body may be 64 KiB (§3.19.5), plus two headers; the socket buffer holds this without a reader.
const MAX_INPUT: usize = 64 * 1024 + 48;
/// The caps O4 runs under in header mode: zero, one byte, the `HELLO` cap, the default `max_body`, the 1 MiB hard cap,
/// one above it, and the largest a caller could pass (clamped to 1 MiB by the table's "never more than 1 MiB").
const CAPS: [u32; 7] = [
    0,
    1,
    64 * 1024,
    256 * 1024,
    1 << 20,
    (1 << 20) + 1,
    u32::MAX,
];

/// The operation every fuzzed dispatch reconciles by; its correlation on the wire is its 16 big-endian bytes. The bytes
/// are not a palindrome, so a little-endian derivation fails O3.
const OPERATION: [u8; 16] = [
    0x5A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
];
const TRACE: [u8; 32] = [0x3C; 32];

fn ids() -> DispatchIds {
    let operation_id = u128::from_be_bytes(OPERATION);
    DispatchIds::new(ReconcileRef::Operation { operation_id }, TRACE)
        .unwrap_or_else(|e| panic!("harness: DispatchIds::new refused a valid operation: {e:?}"))
}

// ---- O4: the header as the frame table states it ---------------------------------------------------------------

/// The sixteen `frame_type` values of the §3.19.5 table.
const TABLE_TYPES: [u8; 16] = [
    0x01, 0x02, 0x08, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x20, 0x21, 0x30, 0x31, 0x40, 0x41, 0x42,
];
/// Types the table lets the host send: direction "host → provider", "either", "the sender of a body", "stream opener
/// → peer" and "stream receiver → sender" (the host opens and receives streams too).
const HOST_SENDABLE: [u8; 11] = [
    0x02, 0x08, 0x10, 0x13, 0x15, 0x20, 0x21, 0x30, 0x40, 0x41, 0x42,
];
/// Session frames, never on a stream: `HELLO_ACK`, `CONFIG_APPLY`, `HEALTH`, `DRAIN`, `SESSION_ERROR`, `SHUTDOWN`.
const SESSION_FRAMES: [u8; 6] = [0x02, 0x08, 0x30, 0x40, 0x41, 0x42];

#[derive(Debug, PartialEq, Eq)]
struct Fields {
    frame_type: u8,
    flags: u16,
    stream_id: u64,
    body_len: u32,
}

/// The table's decode: the fields, or every fault the header has.
fn oracle(bytes: &[u8], cap: u32) -> Result<Fields, Vec<FrameError>> {
    if bytes.len() < 24 {
        return Err(vec![FrameError::Short]);
    }
    let be =
        |r: std::ops::Range<usize>| bytes[r].iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
    let f = Fields {
        frame_type: bytes[5],
        flags: be(6..8) as u16,
        stream_id: be(8..16),
        body_len: be(16..20) as u32,
    };
    let mut faults = Vec::new();
    if &bytes[0..4] != b"NVPV" {
        faults.push(FrameError::BadMagic);
    }
    if bytes[4] != 1 {
        faults.push(FrameError::VersionUnsupported);
    }
    if !TABLE_TYPES.contains(&f.frame_type) {
        faults.push(FrameError::UnknownType);
    }
    if f.flags & !0x0003 != 0 {
        faults.push(FrameError::UndefinedFlags);
    }
    if u64::from(f.body_len) > u64::from(cap).min(1 << 20) {
        faults.push(FrameError::BodyTooLarge);
    }
    if be(20..24) != 0 {
        faults.push(FrameError::ReservedNonZero);
    }
    if faults.is_empty() {
        Ok(f)
    } else {
        Err(faults)
    }
}

fn o4(bytes: &[u8], cap: u32) {
    match (oracle(bytes, cap), decode_header(bytes, cap)) {
        (Ok(want), Ok(h)) => {
            let got = Fields {
                frame_type: h.frame_type as u8,
                flags: h.flags,
                stream_id: h.stream_id,
                body_len: h.body_len,
            };
            assert_eq!(
                got, want,
                "O4: decode_header fields differ from the table's (cap {cap})"
            );
        }
        (Err(faults), Err(e)) => {
            assert!(
                faults.contains(&e),
                "O4: {e:?} is not among the table's faults {faults:?} (cap {cap})"
            )
        }
        (Ok(want), Err(e)) => {
            panic!("O4: decode_header refused ({e:?}) a header the table accepts: {want:?}")
        }
        (Err(faults), Ok(h)) => {
            panic!("O4: decode_header accepted {h:?}; the table refuses it: {faults:?}")
        }
    }
}

// ---- the session ----------------------------------------------------------------------------------------------

/// What the host was asked to do, in order, for O3's comparison.
struct Sent {
    family: u16,
}

fn session(input: &[u8]) {
    let input = &input[..input.len().min(MAX_INPUT)];
    // A harness step that fails panics with "harness:" rather than returning: a target that silently tests nothing
    // (a descriptor leak exhausting socket pairs, say) would otherwise run green. Such a crash is no product finding.
    let (host, mut provider) =
        UnixStream::pair().unwrap_or_else(|e| panic!("harness: socket pair: {e}"));
    // the provider's bytes, non-blocking: a write the buffer cannot take (WouldBlock) cuts the input, never stalls
    provider
        .set_nonblocking(true)
        .unwrap_or_else(|e| panic!("harness: set_nonblocking: {e}"));
    let mut off = 0;
    while off < input.len() {
        match provider.write(&input[off..]) {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => panic!("harness: provider write: {e}"),
        }
    }
    provider
        .shutdown(Shutdown::Write)
        .and_then(|()| provider.set_nonblocking(false))
        .unwrap_or_else(|e| panic!("harness: provider shutdown: {e}"));

    let expect = ProviderExpectation {
        admitted_digest: [0x07; 32],
        families: vec![FamilyRef {
            id: "nv-stx.test.echo.v1".into(),
            major: 1,
        }],
        peer_uid: None,
    };
    let timeouts = Timeouts {
        hello: Duration::from_millis(200),
        shutdown: Duration::from_millis(50),
    };
    let deadline = Duration::from_millis(200);
    // O2: a caller bug is refused before any dispatch can exist: an all-zero reconcile ID builds no DispatchIds
    let zero = DispatchIds::new(ReconcileRef::Operation { operation_id: 0 }, TRACE);
    assert!(
        matches!(zero, Err(ChannelError::InvalidRequest(_))),
        "O2: an all-zero reconcile ID gave {zero:?}"
    );
    let ids = ids();
    let mut sent: Vec<Sent> = Vec::new();
    let established = match HostSession::handshake(host, &expect, timeouts) {
        Err(_) => false,
        Ok(mut s) => {
            let mut closed = false;
            for family in [1u16, 0, 1] {
                let r = s.dispatch(family, 1, b"fz", deadline, &ids);
                if closed {
                    assert!(
                        matches!(r, Err(ChannelError::Unavailable(_))),
                        "O2: closed session gave {r:?}"
                    );
                    continue;
                }
                match &r {
                    Ok(_) => sent.push(Sent { family }),
                    Err(
                        e @ (ChannelError::Interrupted { .. }
                        | ChannelError::DeadlineExceeded { .. }),
                    ) => {
                        // O2: a post-send failure carries the ids it was sent with and maps to effect unknown
                        // with their reconcile identity, never effect none
                        assert_eq!(
                            e.sent_ids(),
                            Some(&ids),
                            "O2: {e:?} does not carry the sent ids"
                        );
                        let mapped = e.to_error();
                        assert_eq!(
                            mapped.effect().name(),
                            "unknown",
                            "O2: {e:?} mapped to {mapped:?}"
                        );
                        assert_eq!(
                            mapped.reconcile(),
                            Some(&ids.reconcile()),
                            "O2: {e:?} reconciles by another identity"
                        );
                        sent.push(Sent { family });
                    }
                    Err(ChannelError::UnknownFamily(_)) | Err(ChannelError::TooLarge(_)) => {}
                    Err(e) => panic!("O2: an open session refused a valid dispatch with {e:?}"),
                }
                if matches!(r, Err(ref e) if e.effect_unknown()) {
                    closed = true;
                }
            }
            let _ = s.shutdown(Duration::from_millis(50));
            true
        }
    };

    // O3: the host's end is closed now (dropped by handshake or shutdown); read everything it wrote
    let mut out = Vec::new();
    match provider.read_to_end(&mut out) {
        Ok(_) => {}
        // A host that closes with provider bytes still unread in its receive queue (it refused a header and read no
        // further) makes Linux report ECONNRESET to this end instead of end of file, after the queued bytes the host
        // wrote (af_unix stream reads return queued data before the socket error). `read_to_end` keeps those bytes in
        // `out`, so O3 still checks everything the host sent. First seen as crash-63ec71d3 (25 bytes: one refused
        // header, one unread byte), 4 November 2026.
        Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
        Err(e) => panic!("harness: reading the host's frames: {e}"),
    }
    o3(&out, established, &sent);
}

fn o3(mut out: &[u8], established: bool, sent: &[Sent]) {
    let mut acks = 0usize;
    let mut dispatches = 0usize;
    let mut first = true;
    while !out.is_empty() {
        let h = decode_header(out, 1 << 20)
            .unwrap_or_else(|e| panic!("O3: host frame header refused: {e:?}"));
        let t = h.frame_type as u8;
        let n = 24 + h.body_len as usize;
        assert!(
            out.len() >= n,
            "O3: host frame {t:#04x} truncated ({} of {n} bytes)",
            out.len()
        );
        let body = &out[24..n];
        assert!(
            HOST_SENDABLE.contains(&t),
            "O3: the host sent {t:#04x}, a provider-only type"
        );
        if SESSION_FRAMES.contains(&t) {
            assert_eq!(
                h.stream_id, 0,
                "O3: session frame {t:#04x} on stream {}",
                h.stream_id
            );
        } else {
            assert_ne!(h.stream_id, 0, "O3: stream frame {t:#04x} on stream 0");
        }
        if t == 0x02 {
            assert!(first, "O3: HELLO_ACK is not the host's first frame");
            acks += 1;
        }
        if t == 0x10 {
            assert_eq!(acks, 1, "O3: DISPATCH before HELLO_ACK");
            let k = dispatches;
            let call = sent.get(k).unwrap_or_else(|| {
                panic!("O3: DISPATCH #{} for a call refused before sending", k + 1)
            });
            assert_eq!(
                h.stream_id,
                2 * k as u64 + 1,
                "O3: DISPATCH #{} on stream {}",
                k + 1,
                h.stream_id
            );
            let d = Dispatch::decode(body).unwrap_or_else(|e| panic!("O3: DISPATCH body: {e}"));
            assert_eq!(
                d.request_id,
                k as u64 + 1,
                "O3: DISPATCH #{} request_id",
                k + 1
            );
            assert_eq!(
                d.family,
                u32::from(call.family),
                "O3: DISPATCH #{} family",
                k + 1
            );
            assert_eq!(
                d.correlation, OPERATION,
                "O3: correlation is not the operation ID's bytes"
            );
            assert_eq!(d.trace, TRACE, "O3: trace not carried unchanged");
            dispatches += 1;
        }
        first = false;
        out = &out[n..];
    }
    assert_eq!(
        acks,
        usize::from(established),
        "O3: {acks} HELLO_ACK for established={established}"
    );
    assert_eq!(
        dispatches,
        sent.len(),
        "O3: {dispatches} DISPATCH frames for {} sent calls",
        sent.len()
    );
}

fuzz_target!(|data: &[u8]| {
    if let Some((&0xFF, rest)) = data.split_first() {
        for cap in CAPS {
            o4(rest, cap);
        }
        return;
    }
    o4(data, 64 * 1024);
    session(data);
});
