//! D36: the provider-hook body path allocates nothing (counting allocator `nv-stx-alloc-count`, SEAM-01 0.18
//! CT-WS-56). #349 made CP-010, CP-011 and CP-012 take caller-owned buffers (`encode_into`, `decode_into`,
//! `seal_in_place`, `open_in_place`, `reconstruct_into`); this binary installs the counting allocator and counts each
//! call on the test thread, with every buffer, key and matrix built before the count.
//!
//! - **Harness health:** each test asserts the positive control (a 4096-byte `Vec` counts at least one allocation and
//!   4096 bytes) before its first measured call and after its last, so an allocator that is not installed, or counting
//!   that is off, fails the test instead of reading as zero.
//! - **DENY (no allocation):** each measured call reports 0 allocations and 0 reallocations.
//! - **PRESERVE (the call did its work):** each result is checked (round trip, the vector bytes, or `DataPresent`
//!   with the caller's buffers untouched), so a zero cannot come from a call that did nothing.
//!
//! Counts are per thread (CT-WS-56): every measured call is synchronous on the test thread.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)] // an integration-test file (SEAM-01 §3.11); it prints the measured-and-reported figures (frame forms, degraded reads)

use aws_lc_rs::aead::{AES_256_GCM, LessSafeKey, UnboundKey};
use nv_stx_alloc_count::{AllocStats, CountingAlloc, count};
use nv_stx_cp_010_compression::{
    EncodeScratch, EncodedLen, FrameChecks, Lz4Form, SoftwareCodec, max_encoded_len,
};
use nv_stx_cp_011_crypto_at_rest::SoftwareEngine as AesEngine;
use nv_stx_cp_012_ec::{EngineChoice, Field, ParityMatrix, Reconstruction, select_engine};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

const SIZES: [usize; 2] = [4 << 10, 1 << 20];
const KEY: [u8; 32] = [0x42; 32];
const NONCE: [u8; 12] = [7; 12];
const AAD: &[u8] = b"nv-stx d36 provider alloc";

/// The harness gate: counting is on and this binary's allocator is the counting one.
fn control() {
    let (v, s) = count(|| vec![0u8; 4096]);
    assert!(
        s.allocs >= 1 && s.bytes >= 4096,
        "harness: the counting allocator saw {s:?} for a 4096-byte Vec (not installed or not counting)"
    );
    drop(v);
}

fn zero(what: &str, s: AllocStats) {
    assert_eq!(
        (s.allocs, s.reallocs),
        (0, 0),
        "{what}: the provider call allocated ({s:?})"
    );
}

/// Seeded xorshift bytes (incompressible) or a repeating text (compressible).
fn record(size: usize, compressible: bool) -> Vec<u8> {
    if compressible {
        return b"nv-stx object payload, repeated for lz4. "
            .iter()
            .copied()
            .cycle()
            .take(size)
            .collect();
    }
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

const FORMS: [(&str, Lz4Form); 3] = [
    ("block", Lz4Form::Block),
    ("frame-plain", Lz4Form::Frame(FrameChecks::None)),
    (
        "frame-checked",
        Lz4Form::Frame(FrameChecks::BlockAndContent),
    ),
];

#[test]
fn cp010_block_encode_with_scratch_and_block_decode_allocate_nothing() {
    control();
    // the worker's reusable hash table, built once outside the measured calls
    let mut scratch = EncodeScratch::new();
    for size in SIZES {
        for compressible in [false, true] {
            let input = record(size, compressible);
            let mut out = vec![0u8; max_encoded_len(Lz4Form::Block, size).unwrap()];
            let what = format!("cp010 block encode_into_with {size} compressible={compressible}");
            let (r, s) = count(|| {
                SoftwareCodec.encode_into_with(Lz4Form::Block, &input, &mut out, &mut scratch)
            });
            zero(&what, s);
            match r.unwrap() {
                EncodedLen::Compressed(n) => {
                    assert!(compressible, "{what}: random bytes compressed");
                    // the scratch path writes the same bytes as the plain call
                    let mut plain = vec![0u8; out.len()];
                    let m = SoftwareCodec.encode_into(Lz4Form::Block, &input, &mut plain);
                    assert_eq!(m.unwrap(), EncodedLen::Compressed(n), "{what}");
                    assert_eq!(plain[..n], out[..n], "{what}: same bytes as encode_into");
                    let mut back = vec![0u8; size];
                    let (r, s) =
                        count(|| SoftwareCodec.decode_into(Lz4Form::Block, &out[..n], &mut back));
                    r.unwrap();
                    zero(&format!("cp010 block decode_into {size}"), s);
                    assert_eq!(back, input, "{what}: round trip");
                }
                EncodedLen::Incompressible => {
                    assert!(!compressible, "{what}: text not compressed");
                }
            }
        }
    }
    control();
}

/// The positive control for the scratch: without it, the block encode allocates its hash table on every call. This
/// is what the D36 counting-allocator test found in `encode_into` (one allocation of 8 KiB at 4 KiB), and why the
/// data path holds an `EncodeScratch`.
#[test]
fn cp010_block_encode_without_scratch_allocates_its_table() {
    control();
    let input = record(4 << 10, true);
    let mut out = vec![0u8; max_encoded_len(Lz4Form::Block, input.len()).unwrap()];
    let (r, s) = count(|| SoftwareCodec.encode_into(Lz4Form::Block, &input, &mut out));
    r.unwrap();
    assert!(s.allocs >= 1, "the per-call table is allocated: {s:?}");
    control();
}

/// The frame forms allocate inside lz4_flex's frame encoder and decoder (documented on `SoftwareCodec`). They are
/// measured and reported, not asserted to zero; the round trip is still checked.
#[test]
fn cp010_frame_forms_are_measured_and_reported() {
    control();
    for (name, form) in FORMS.into_iter().filter(|(n, _)| *n != "block") {
        for size in SIZES {
            let input = record(size, true);
            let mut out = vec![0u8; max_encoded_len(form, size).unwrap()];
            let (r, enc) = count(|| SoftwareCodec.encode_into(form, &input, &mut out));
            let EncodedLen::Compressed(n) = r.unwrap() else {
                panic!("{name} {size}: text not compressed")
            };
            let mut back = vec![0u8; size];
            let (r, dec) = count(|| SoftwareCodec.decode_into(form, &out[..n], &mut back));
            r.unwrap();
            assert_eq!(back, input, "{name} {size}: round trip");
            println!(
                "nv-stx-provider-alloc: cp010 {name} {size} encode allocs={} bytes={} decode allocs={} bytes={}",
                enc.allocs, enc.bytes, dec.allocs, dec.bytes
            );
        }
    }
    control();
}

#[test]
fn cp011_seal_and_open_in_place_allocate_nothing() {
    control();
    for size in SIZES {
        let plain = record(size, false);
        let mut buf = plain.clone();
        let key = UnboundKey::new(&AES_256_GCM, &KEY).unwrap();
        let (params, s) = count(|| AesEngine.seal_in_place(key, NONCE, AAD, &mut buf));
        let params = params.unwrap();
        zero(&format!("cp011 seal_in_place {size}"), s);
        assert_ne!(buf, plain, "seal changed the buffer");
        let open_key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &KEY).unwrap());
        let (r, s) = count(|| AesEngine.open_in_place(&open_key, &params, AAD, &mut buf));
        r.unwrap();
        zero(&format!("cp011 open_in_place {size}"), s);
        assert_eq!(buf, plain, "round trip");
    }
    control();
}

/// CP-011's per-record key schedule (SEAM-15 INV-KEY-13: one key seals one record) is measured on its own and
/// reported, not asserted: it is the key setup before the seal call, not the seal call's body.
#[test]
fn cp011_key_setup_is_measured_and_reported() {
    control();
    let (k, s) = count(|| UnboundKey::new(&AES_256_GCM, &KEY));
    k.unwrap();
    println!(
        "nv-stx-provider-alloc: cp011 UnboundKey::new allocs={} reallocs={} bytes={}",
        s.allocs, s.reallocs, s.bytes
    );
    control();
}

/// The committed Cauchy coefficients for `k`+`m` from CP-012's vector file.
fn cauchy(k: u8, m: u8) -> ParityMatrix {
    const VECTORS: &str =
        include_str!("../../../schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt");
    let case = format!("case = cauchy-{k}+{m}");
    let block = VECTORS
        .split("\n\n")
        .find(|b| b.lines().any(|l| l == case))
        .unwrap();
    let c = block
        .lines()
        .find_map(|l| l.strip_prefix("coefficients = "))
        .unwrap()
        .replace(',', "");
    let coefficients = (0..c.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&c[i..i + 2], 16).unwrap())
        .collect();
    ParityMatrix::new(Field::Gf256Poly11D, k, m, coefficients).unwrap()
}

/// CP-012: encode and the healthy read allocate nothing. A degraded read allocates only the small `k × k` system and
/// the list of the fragments chosen to solve it (documented on CP-012's `SoftwareEngine`), so its allocation count and
/// bytes are the same at 4 KiB and at 1 MiB: nothing grows with the record. The degraded figures are reported.
#[test]
fn cp012_encode_and_healthy_read_allocate_nothing_and_a_degraded_read_does_not_grow_with_size() {
    control();
    let engine = select_engine(EngineChoice::Software).unwrap();
    let mut degraded: Vec<(String, AllocStats)> = Vec::new();
    for (k, m) in [(4u8, 2u8), (8, 3)] {
        let mx = cauchy(k, m);
        for size in SIZES {
            let frag = size / usize::from(k);
            let rec = record(frag * usize::from(k), false);
            let data: Vec<&[u8]> = rec.chunks(frag).collect();
            let mut parity = vec![vec![0u8; frag]; usize::from(m)];
            let mut out: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
            let (r, s) = count(|| engine.encode_into(&mx, &data, &mut out));
            r.unwrap();
            zero(&format!("cp012 {k}+{m} encode_into {size}"), s);
            drop(out);
            assert!(
                parity.iter().any(|p| p.iter().any(|b| *b != 0)),
                "parity written"
            );
            let all: Vec<&[u8]> = data
                .iter()
                .copied()
                .chain(parity.iter().map(Vec::as_slice))
                .collect();
            for lost in [vec![], vec![0], vec![0, 1]] {
                let frags: Vec<Option<&[u8]>> = all
                    .iter()
                    .enumerate()
                    .map(|(i, f)| (!lost.contains(&i)).then_some(*f))
                    .collect();
                let mut back = vec![vec![0xA5u8; frag]; usize::from(k)];
                let mut out: Vec<&mut [u8]> = back.iter_mut().map(Vec::as_mut_slice).collect();
                let (r, s) = count(|| engine.reconstruct_into(&mx, &frags, &mut out));
                let r = r.unwrap();
                if lost.is_empty() {
                    zero(&format!("cp012 {k}+{m} healthy read {size}"), s);
                } else {
                    println!(
                        "nv-stx-provider-alloc: cp012 {k}+{m} degraded read {size} lost {lost:?} allocs={} bytes={}",
                        s.allocs, s.bytes
                    );
                    degraded.push((format!("{k}+{m} lost {lost:?}"), s));
                }
                drop(out);
                if lost.is_empty() {
                    assert_eq!(r, Reconstruction::DataPresent);
                    assert!(
                        back.iter().flatten().all(|b| *b == 0xA5),
                        "healthy read wrote out"
                    );
                } else {
                    assert_eq!(r, Reconstruction::Rebuilt);
                    for i in &lost {
                        assert_eq!(back[*i], data[*i], "{k}+{m} {size} lost {lost:?}");
                    }
                }
            }
        }
    }
    // each degraded case was measured at both sizes; its allocations must not depend on the size
    for (case, s) in &degraded {
        let same: Vec<&AllocStats> = degraded
            .iter()
            .filter(|(c, _)| c == case)
            .map(|(_, s)| s)
            .collect();
        assert_eq!(same.len(), SIZES.len(), "{case}");
        assert!(
            same.iter()
                .all(|t| t.allocs == s.allocs && t.bytes == s.bytes && t.reallocs == s.reallocs),
            "{case}: the degraded read's allocations grow with the record: {same:?}"
        );
        assert!(
            s.allocs >= 1,
            "{case}: the documented k x k system was not seen: {s:?}"
        );
    }
    control();
}
