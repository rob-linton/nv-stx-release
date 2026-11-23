//! S4.8 task 2: the device decoder releases no byte a device produced before it is verified (SEAM-10 owner's ruling
//! on OD-FFI-15, nv-stx8). The device is a fake behind `Lz4BlockDevice`, so every rule runs off card: an honest device
//! is served (ALLOW), and a corrupted output, a wrong length, a device error and a timeout are each refused with the
//! caller's buffer untouched (DENY). The oracle for "honest" is the committed liblz4 reference vectors' plaintext, not
//! the decoder under test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Once};

use nv_stx_cp_010_compression::{
    CodecError, DecoderChoice, DeviceFault, FrameChecks, Lz4BlockDevice, Lz4Form, SoftwareCodec,
    VerifiedDeviceDecoder, select_decoder, select_decoder_with_device,
};

const VECTORS: &str =
    include_str!("../../../schemas/records/fixtures/ext/cp-010/lz4-records.v1.txt");
const SENTINEL: u8 = 0xA5;

struct Vector {
    name: String,
    form: Lz4Form,
    plaintext: Vec<u8>,
    reference: Vec<u8>,
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vectors() -> Vec<Vector> {
    let mut plain = BTreeMap::new();
    let mut out = Vec::new();
    for block in VECTORS.split("\n\n") {
        let f: BTreeMap<&str, &str> = block
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(|l| l.split_once(" = ").unwrap())
            .collect();
        if let Some(case) = f.get("case") {
            plain.insert((*case).to_owned(), unhex(f["plaintext"]));
        } else if let Some(v) = f.get("vector") {
            let (form_name, case) = v.split_once('/').unwrap();
            let form = match form_name {
                "block" => Lz4Form::Block,
                "frame-plain" => Lz4Form::Frame(FrameChecks::None),
                "frame-checked" => Lz4Form::Frame(FrameChecks::BlockAndContent),
                other => panic!("unknown form {other}"),
            };
            out.push(Vector {
                name: (*v).to_owned(),
                form,
                plaintext: plain[case].clone(),
                reference: unhex(f["reference"]),
            });
        }
    }
    assert!(out.len() >= 8, "harness: the vector file is present");
    out
}

/// The block-form vectors with a non-empty plaintext (the ones a device is asked to decode).
fn block_vectors() -> Vec<Vector> {
    let v: Vec<Vector> = vectors()
        .into_iter()
        .filter(|v| v.form == Lz4Form::Block && !v.plaintext.is_empty())
        .collect();
    assert!(v.len() >= 3, "harness: NO DATA (no block vectors)");
    v
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    /// Decodes correctly (lz4_flex) and reports the right length.
    Honest,
    /// Decodes, then flips one bit of the byte at this index (modulo the length).
    Corrupt(usize),
    /// Decodes correctly but reports this many bytes more (or fewer) than the record's length.
    Length(i64),
    /// Reports a device error.
    Fail,
    /// Reports a timeout.
    Timeout,
}

struct Fake {
    mode: Mode,
    calls: AtomicUsize,
}

impl Fake {
    fn new(mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            mode,
            calls: AtomicUsize::new(0),
        })
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Lz4BlockDevice for Fake {
    fn decompress_lz4_block(
        &self,
        compressed: &[u8],
        staging: &mut [u8],
    ) -> Result<u64, DeviceFault> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let n = staging.len() as u64;
        match self.mode {
            Mode::Fail => return Err(DeviceFault::Status("DataIntegrity".into())),
            Mode::Timeout => return Err(DeviceFault::TimedOut),
            _ => {}
        }
        SoftwareCodec
            .decode_into(Lz4Form::Block, compressed, staging)
            .map_err(|e| DeviceFault::Status(e.to_string()))?;
        match self.mode {
            Mode::Corrupt(i) => {
                let i = i % staging.len();
                staging[i] ^= 0x01;
                Ok(n)
            }
            Mode::Length(d) => Ok(n.checked_add_signed(d).unwrap()),
            _ => Ok(n),
        }
    }
}

fn decoder(fake: &Arc<Fake>) -> VerifiedDeviceDecoder {
    VerifiedDeviceDecoder::new(fake.clone())
}

/// ALLOW: a device whose output equals the CPU decode is served, for every block vector, once per record.
#[test]
fn allow_a_byte_equal_device_output_is_served() {
    let fake = Fake::new(Mode::Honest);
    let d = decoder(&fake);
    let vs = block_vectors();
    for v in &vs {
        let mut out = vec![SENTINEL; v.plaintext.len()];
        d.decode_into(Lz4Form::Block, &v.reference, &mut out, &v.name)
            .unwrap();
        assert_eq!(out, v.plaintext, "{}", v.name);
    }
    assert_eq!(fake.calls(), vs.len(), "one device task per record");
}

/// DENY: a device output that differs from the CPU decode in one bit, anywhere, is refused and nothing is released.
#[test]
fn deny_a_corrupted_device_output_is_refused_and_no_byte_is_released() {
    for v in block_vectors() {
        let n = v.plaintext.len();
        for at in [0, n / 2, n - 1] {
            let fake = Fake::new(Mode::Corrupt(at));
            let mut out = vec![SENTINEL; n];
            assert_eq!(
                decoder(&fake).decode_into(Lz4Form::Block, &v.reference, &mut out, &v.name),
                Err(CodecError::DeviceRefused),
                "{} byte {at}",
                v.name
            );
            assert!(
                out.iter().all(|b| *b == SENTINEL),
                "{} byte {at}: a byte was released",
                v.name
            );
            assert_eq!(fake.calls(), 1);
        }
    }
}

/// DENY: a device that reports another length than the record's declared one is refused, even when its bytes are
/// right, and nothing is released.
#[test]
fn deny_a_device_length_other_than_the_records_is_refused() {
    for v in block_vectors() {
        for delta in [-1i64, 1, -(v.plaintext.len() as i64)] {
            let fake = Fake::new(Mode::Length(delta));
            let mut out = vec![SENTINEL; v.plaintext.len()];
            assert_eq!(
                decoder(&fake).decode_into(Lz4Form::Block, &v.reference, &mut out, &v.name),
                Err(CodecError::DeviceRefused),
                "{} delta {delta}",
                v.name
            );
            assert!(out.iter().all(|b| *b == SENTINEL), "{}", v.name);
        }
    }
}

/// DENY: a device error and a timeout are refused; neither is answered with the CPU decode.
#[test]
fn deny_a_device_error_or_timeout_is_refused_and_no_byte_is_released() {
    for mode in [Mode::Fail, Mode::Timeout] {
        for v in block_vectors() {
            let fake = Fake::new(mode);
            let mut out = vec![SENTINEL; v.plaintext.len()];
            assert_eq!(
                decoder(&fake).decode_into(Lz4Form::Block, &v.reference, &mut out, &v.name),
                Err(CodecError::DeviceRefused),
                "{mode:?} {}",
                v.name
            );
            assert!(out.iter().all(|b| *b == SENTINEL), "{mode:?} {}", v.name);
            assert_eq!(fake.calls(), 1);
        }
    }
}

/// The process-wide subscriber: it writes each event as `LEVEL name=value ...` (values in their `Debug` form, so a `%`
/// field shows its `Display` text and a string literal is quoted) into the emitting thread's buffer. It is the global
/// default, set once, because a scoped one races the other test threads' callsite registration (an event can be
/// cached as uninteresting before the scoped subscriber exists). tracing-subscriber is confined to the services
/// (INV-WS-57).
struct Capture;

thread_local! {
    static CAPTURED: RefCell<String> = const { RefCell::new(String::new()) };
}

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        let _ = write!(self.0, " {}={value:?}", field.name());
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = event.metadata().level().to_string();
        event.record(&mut Fields(&mut line));
        line.push('\n');
        CAPTURED.with(|c| c.borrow_mut().push_str(&line));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Runs `f` and returns the text of every event it emitted on this thread.
fn captured(f: impl FnOnce()) -> String {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        tracing::subscriber::set_global_default(Capture)
            .expect("harness: no other global subscriber");
    });
    CAPTURED.with(|c| c.borrow_mut().clear());
    f();
    CAPTURED.with(|c| c.take())
}

/// Each refusal is logged at WARN with the caller's locator and the device status; an honest decode logs nothing.
#[test]
fn every_refusal_is_logged_with_the_locator_and_the_device_status() {
    let v = &block_vectors()[0];
    let cases = [
        (Mode::Corrupt(0), "device_status=\"success\""),
        (Mode::Length(1), "device_status=\"success\""),
        (Mode::Fail, "device_status=device status DataIntegrity"),
        (Mode::Timeout, "device_status=device timeout"),
    ];
    for (mode, status) in cases {
        let fake = Fake::new(mode);
        let locator = format!("pool-7/seg-3@{mode:?}");
        let log = captured(|| {
            let mut out = vec![SENTINEL; v.plaintext.len()];
            assert!(
                decoder(&fake)
                    .decode_into(Lz4Form::Block, &v.reference, &mut out, &locator)
                    .is_err()
            );
        });
        assert!(log.contains("WARN"), "{mode:?}: {log}");
        assert!(
            log.contains(&format!("locator={locator}")),
            "{mode:?}: {log}"
        );
        assert!(log.contains(status), "{mode:?}: {log}");
    }
    let fake = Fake::new(Mode::Honest);
    let log = captured(|| {
        let mut out = vec![SENTINEL; v.plaintext.len()];
        decoder(&fake)
            .decode_into(Lz4Form::Block, &v.reference, &mut out, &"ok")
            .unwrap();
    });
    assert!(log.is_empty(), "an honest decode logged: {log}");
}

/// The frame forms never reach the device: refused as the Doca decoder's, never decoded on the CPU in its place.
#[test]
fn frame_forms_are_refused_by_the_device_decoder_before_any_device_call() {
    let fake = Fake::new(Mode::Honest);
    let d = decoder(&fake);
    let frames: Vec<Vector> = vectors()
        .into_iter()
        .filter(|v| v.form != Lz4Form::Block)
        .collect();
    assert!(!frames.is_empty(), "harness: NO DATA (no frame vectors)");
    for v in &frames {
        let mut out = vec![SENTINEL; v.plaintext.len()];
        assert_eq!(
            d.decode_into(v.form, &v.reference, &mut out, &v.name),
            Err(CodecError::Unavailable(DecoderChoice::Doca)),
            "{}",
            v.name
        );
        assert!(out.iter().all(|b| *b == SENTINEL), "{}", v.name);
        // paired positive: the software decoder reads the same record
        let mut sw = vec![0u8; v.plaintext.len()];
        SoftwareCodec
            .decode_into(v.form, &v.reference, &mut sw)
            .unwrap();
        assert_eq!(sw, v.plaintext, "{}", v.name);
    }
    assert_eq!(fake.calls(), 0, "a frame record reached the device");
}

/// A record the CPU decoder refuses (truncated, or declared one byte longer) is refused before the device sees it.
#[test]
fn a_malformed_record_is_refused_before_the_device_sees_it() {
    let fake = Fake::new(Mode::Honest);
    let d = decoder(&fake);
    let v = &block_vectors()[0];
    let mut out = vec![SENTINEL; v.plaintext.len()];
    let cut = &v.reference[..v.reference.len() - 1];
    assert_eq!(
        d.decode_into(Lz4Form::Block, cut, &mut out, &"cut"),
        Err(CodecError::Malformed)
    );
    let mut longer = vec![SENTINEL; v.plaintext.len() + 1];
    assert_eq!(
        d.decode_into(Lz4Form::Block, &v.reference, &mut longer, &"longer"),
        Err(CodecError::Malformed)
    );
    assert!(out.iter().chain(&longer).all(|b| *b == SENTINEL));
    assert_eq!(fake.calls(), 0);
    // paired positive on the same decoder
    d.decode_into(Lz4Form::Block, &v.reference, &mut out, &"whole")
        .unwrap();
    assert_eq!(out, v.plaintext);
}

/// Without a lent device, `Doca` is refused in every build, never answered with the software decoder.
#[test]
fn doca_without_a_device_is_refused() {
    for got in [
        select_decoder(DecoderChoice::Doca),
        select_decoder_with_device(DecoderChoice::Doca, None),
    ] {
        assert_eq!(
            got.err(),
            Some(CodecError::Unavailable(DecoderChoice::Doca))
        );
    }
    let fake = Fake::new(Mode::Honest);
    let sw = select_decoder_with_device(DecoderChoice::Software, Some(fake.clone())).unwrap();
    assert_eq!(sw.choice(), DecoderChoice::Software);
}

/// A generic-host build (no feature `doca`) refuses `Doca` even over a device, and never calls it.
#[cfg(not(feature = "doca"))]
#[test]
fn without_feature_doca_doca_is_refused_even_with_a_device() {
    let fake = Fake::new(Mode::Honest);
    assert_eq!(
        select_decoder_with_device(DecoderChoice::Doca, Some(fake.clone())).err(),
        Some(CodecError::Unavailable(DecoderChoice::Doca))
    );
    assert_eq!(fake.calls(), 0);
}

/// With feature `doca`, `Doca` over a lent device is the verified decoder, through the engine-agnostic `Decoder`.
#[cfg(feature = "doca")]
#[test]
fn with_feature_doca_doca_over_a_device_is_the_verified_decoder() {
    let v = &block_vectors()[0];
    let honest = Fake::new(Mode::Honest);
    let d = select_decoder_with_device(DecoderChoice::Doca, Some(honest.clone())).unwrap();
    assert_eq!(d.choice(), DecoderChoice::Doca);
    assert_eq!(
        d.decode(Lz4Form::Block, &v.reference, v.plaintext.len())
            .unwrap(),
        v.plaintext
    );
    let mut out = vec![SENTINEL; v.plaintext.len()];
    d.decode_into_at(Lz4Form::Block, &v.reference, &mut out, &v.name)
        .unwrap();
    assert_eq!(out, v.plaintext);
    assert_eq!(honest.calls(), 2);
    // DENY through the same API: a corrupted device output is refused and nothing is released
    let bad = Fake::new(Mode::Corrupt(0));
    let d = select_decoder_with_device(DecoderChoice::Doca, Some(bad)).unwrap();
    let mut out = vec![SENTINEL; v.plaintext.len()];
    assert_eq!(
        d.decode_into(Lz4Form::Block, &v.reference, &mut out),
        Err(CodecError::DeviceRefused)
    );
    assert!(out.iter().all(|b| *b == SENTINEL));
    assert!(
        d.decode(Lz4Form::Block, &v.reference, v.plaintext.len())
            .is_err()
    );
    // the frame forms stay refused through the Decoder too
    let frame = Lz4Form::Frame(FrameChecks::BlockAndContent);
    assert_eq!(
        d.decode(frame, &v.reference, v.plaintext.len()).err(),
        Some(CodecError::Unavailable(DecoderChoice::Doca))
    );
}
