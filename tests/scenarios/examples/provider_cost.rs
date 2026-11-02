//! Provider-cost microbenchmark (D36; MASTER_PLAN §9.11.18, MVP §18): logical bytes/s of each software data-path
//! provider against the core-only baselines, on the call shape the data path uses.
//!
//! - `none` is the core-only baseline: no provider call (SEAM-16 "`none` performs no provider invocation"); the
//!   harness only walks the batch. `null` is an in-place identity provider reached through the same `&dyn BatchEngine`
//!   call as every provider, one virtual call per batch (INV-EXT-41), so `null` minus `none` is the dispatch cost.
//!   `memcpy` copies the batch once: the DRAM reference for the §9.11.18 narrowest-stage comparison.
//! - Providers use their caller-buffer calls (`encode_into`, `decode_into`, `seal_in_place`, `open_in_place`,
//!   `reconstruct_into`) on buffers allocated once before timing, as a pooled data path would.
//! - Logical bytes: encode and seal count input bytes, decode and open count output bytes, EC counts the k data
//!   fragments' bytes.
//! - Allocation is not measured (`"allocation": "not measured"` on every row, never 0) until nv-stx's allowlisted
//!   `nv-stx-testkit::alloc_count` lands (SEAM-01 ruling, 2 Nov 2026); the caller-buffer calls are allocation-free by
//!   their shape (they return no owned buffer), which review and the sentinel tests check.
//! - Harness health: every row checks its result before and after timing (round trip, or equality with the expected
//!   bytes) and must run for at least `--min-ms`; a row that fails either is NO DATA, prints no number, and the run
//!   exits 2. Numbers from a shared workstation or builder are indicative only; the published figures come from the
//!   generic-host beds, labelled with their evidence class.
//!
//! Usage: `cargo run --release -p nv-stx-scenarios --example provider_cost -- [--quick] [--sizes 4096,1048576]
//! [--reps 5] [--min-ms 200] [--json FILE]`
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)] // a benchmark binary (test tooling, SEAM-01 §3.11)

use std::fmt::Write as _;
use std::hint::black_box;
use std::time::{Duration, Instant};

use aws_lc_rs::aead::{AES_256_GCM, LessSafeKey, UnboundKey};
use nv_stx_cp_010_compression::{
    EncodedLen, FrameChecks, Lz4Form, MAX_LOGICAL_LEN, SoftwareCodec, max_encoded_len,
};
use nv_stx_cp_011_crypto_at_rest::{AeadParams, SoftwareEngine as AesEngine};
use nv_stx_cp_012_ec::{Field, ParityMatrix, Reconstruction, SoftwareEngine as EcEngine};

const EC_VECTORS: &str =
    include_str!("../../../schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt");
const KEY: [u8; 32] = [0x42; 32];
const NONCE: [u8; 12] = [0x24; 12];
const AAD: &[u8] = b"nv-stx provider-cost benchmark record AAD";

/// One provider operation over a batch of records. `run` is called once per batch through `&dyn BatchEngine`.
trait BatchEngine {
    fn run(&mut self) -> bool;
    /// Whether the current outputs are correct (checked before and after timing).
    fn check(&mut self) -> bool;
    fn logical_bytes(&self) -> u64;
}

fn seeded(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect()
}

fn compressible(len: usize, seed: u64) -> Vec<u8> {
    let words: [&[u8]; 8] = [
        b"bucket ",
        b"object ",
        b"manifest ",
        b"replica ",
        b"stripe ",
        b"tenant ",
        b"namespace ",
        b"record ",
    ];
    let r = seeded(len / 4 + 8, seed);
    let mut out = Vec::with_capacity(len + 16);
    let mut i = 0;
    while out.len() < len {
        out.extend_from_slice(words[usize::from(r[i % r.len()] % 8)]);
        i += 1;
    }
    out.truncate(len);
    out
}

/// A batch of `count` records of `size` bytes.
fn batch(size: usize, count: usize, content: &str) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| match content {
            "compressible" => compressible(size, 7 + i as u64),
            _ => seeded(size, 7 + i as u64),
        })
        .collect()
}

// ---- baselines

struct NoneRow(Vec<Vec<u8>>);
impl BatchEngine for NoneRow {
    fn run(&mut self) -> bool {
        for r in &self.0 {
            black_box(r.as_slice());
        }
        true
    }
    fn check(&mut self) -> bool {
        true
    }
    fn logical_bytes(&self) -> u64 {
        self.0.iter().map(|r| r.len() as u64).sum()
    }
}

struct NullRow(Vec<Vec<u8>>, Vec<Vec<u8>>);
impl BatchEngine for NullRow {
    fn run(&mut self) -> bool {
        // the identity provider: borrows each record in place and changes nothing
        for r in &mut self.0 {
            black_box(r.as_mut_slice());
        }
        true
    }
    fn check(&mut self) -> bool {
        self.0 == self.1
    }
    fn logical_bytes(&self) -> u64 {
        self.0.iter().map(|r| r.len() as u64).sum()
    }
}

struct MemcpyRow(Vec<Vec<u8>>, Vec<Vec<u8>>);
impl BatchEngine for MemcpyRow {
    fn run(&mut self) -> bool {
        for (src, dst) in self.0.iter().zip(&mut self.1) {
            dst.copy_from_slice(src);
        }
        black_box(&self.1);
        true
    }
    fn check(&mut self) -> bool {
        self.0 == self.1
    }
    fn logical_bytes(&self) -> u64 {
        self.0.iter().map(|r| r.len() as u64).sum()
    }
}

// ---- CP-010

struct Lz4Encode {
    form: Lz4Form,
    input: Vec<Vec<u8>>,
    out: Vec<Vec<u8>>,
    lens: Vec<Option<usize>>,
}
impl BatchEngine for Lz4Encode {
    fn run(&mut self) -> bool {
        for ((i, o), l) in self.input.iter().zip(&mut self.out).zip(&mut self.lens) {
            match SoftwareCodec.encode_into(self.form, i, o) {
                Ok(EncodedLen::Compressed(n)) => *l = Some(n),
                Ok(EncodedLen::Incompressible) => *l = None,
                Err(_) => return false,
            }
        }
        true
    }
    fn check(&mut self) -> bool {
        self.input
            .iter()
            .zip(&self.out)
            .zip(&self.lens)
            .all(|((i, o), l)| match l {
                Some(n) => {
                    SoftwareCodec
                        .decode(self.form, &o[..*n], i.len())
                        .ok()
                        .as_ref()
                        == Some(i)
                }
                None => true,
            })
    }
    fn logical_bytes(&self) -> u64 {
        self.input.iter().map(|r| r.len() as u64).sum()
    }
}

struct Lz4Decode {
    form: Lz4Form,
    encoded: Vec<Vec<u8>>,
    expect: Vec<Vec<u8>>,
    out: Vec<Vec<u8>>,
}
impl BatchEngine for Lz4Decode {
    fn run(&mut self) -> bool {
        self.encoded
            .iter()
            .zip(&mut self.out)
            .all(|(e, o)| SoftwareCodec.decode_into(self.form, e, o).is_ok())
    }
    fn check(&mut self) -> bool {
        self.out == self.expect
    }
    fn logical_bytes(&self) -> u64 {
        self.expect.iter().map(|r| r.len() as u64).sum()
    }
}

// ---- CP-011

fn key() -> UnboundKey {
    UnboundKey::new(&AES_256_GCM, &KEY).unwrap()
}

struct KeySetup(usize);
impl BatchEngine for KeySetup {
    fn run(&mut self) -> bool {
        for _ in 0..self.0 {
            black_box(LessSafeKey::new(key()));
        }
        true
    }
    fn check(&mut self) -> bool {
        true
    }
    fn logical_bytes(&self) -> u64 {
        0
    }
}

/// Seals each record in place with a fresh key (one DEK per record, SEAM-15 INV-KEY-13); `run` restores the
/// plaintext afterwards would be a second pass, so each timed pass re-seals the previous ciphertext (same cost).
struct AesSeal {
    plain: Vec<Vec<u8>>,
    buf: Vec<Vec<u8>>,
    params: Vec<Option<AeadParams>>,
}
impl BatchEngine for AesSeal {
    fn run(&mut self) -> bool {
        for (b, p) in self.buf.iter_mut().zip(&mut self.params) {
            match AesEngine.seal_in_place(key(), NONCE, AAD, b) {
                Ok(x) => *p = Some(x),
                Err(_) => return false,
            }
        }
        true
    }
    fn check(&mut self) -> bool {
        // restore and seal once from the plaintext, then open: the round trip must give the plaintext back
        let k = LessSafeKey::new(key());
        self.plain.iter().all(|pl| {
            let mut b = pl.clone();
            let Ok(p) = AesEngine.seal_in_place(key(), NONCE, AAD, &mut b) else {
                return false;
            };
            AesEngine.open_in_place(&k, &p, AAD, &mut b).is_ok() && &b == pl
        })
    }
    fn logical_bytes(&self) -> u64 {
        self.plain.iter().map(|r| r.len() as u64).sum()
    }
}

/// Opens each record in place. An in-place open consumes its ciphertext, so every pass first restores it with one copy
/// per record: this row is "open plus a copy". `cp011.open-restore-copy` times that copy alone, and the open's own cost
/// is the difference of the two rows' ns/record.
struct AesOpen {
    sealed: Vec<(Vec<u8>, AeadParams)>,
    plain: Vec<Vec<u8>>,
    buf: Vec<Vec<u8>>,
}
impl BatchEngine for AesOpen {
    fn run(&mut self) -> bool {
        for ((c, p), b) in self.sealed.iter().zip(&mut self.buf) {
            b.copy_from_slice(c);
            let k = LessSafeKey::new(key());
            if AesEngine.open_in_place(&k, p, AAD, b).is_err() {
                return false;
            }
        }
        true
    }
    fn check(&mut self) -> bool {
        self.buf == self.plain
    }
    fn logical_bytes(&self) -> u64 {
        self.plain.iter().map(|r| r.len() as u64).sum()
    }
}

// ---- CP-012

fn matrix(case: &str) -> ParityMatrix {
    for block in EC_VECTORS.split("\n\n") {
        let get = |k: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{k} = ")).map(str::to_owned))
        };
        if get("case").as_deref() == Some(case) {
            let k: u8 = get("k").unwrap().parse().unwrap();
            let m: u8 = get("m").unwrap().parse().unwrap();
            let c = get("coefficients").unwrap().replace(',', "");
            let coefficients = (0..c.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&c[i..i + 2], 16).unwrap())
                .collect();
            return ParityMatrix::new(Field::Gf256Poly11D, k, m, coefficients).unwrap();
        }
    }
    panic!("no EC vector {case}")
}

/// One stripe per record: k data fragments of `size / k` bytes and m parity fragments.
struct Stripe {
    data: Vec<Vec<u8>>,
    parity: Vec<Vec<u8>>,
    out: Vec<Vec<u8>>,
}

fn stripes(mx: &ParityMatrix, records: &[Vec<u8>]) -> Vec<Stripe> {
    let k = usize::from(mx.k());
    records
        .iter()
        .map(|r| {
            let flen = (r.len() / k).max(1);
            let data: Vec<Vec<u8>> = (0..k)
                .map(|j| {
                    let mut f = r.get(j * flen..(j + 1) * flen).unwrap_or(&[]).to_vec();
                    f.resize(flen, 0);
                    f
                })
                .collect();
            let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
            let parity = EcEngine.encode(mx, &refs).unwrap();
            Stripe {
                out: vec![vec![0u8; flen]; usize::from(mx.m().max(mx.k()))],
                data,
                parity,
            }
        })
        .collect()
}

struct EcEncode {
    mx: ParityMatrix,
    s: Vec<Stripe>,
}
impl BatchEngine for EcEncode {
    fn run(&mut self) -> bool {
        let m = usize::from(self.mx.m());
        self.s.iter_mut().all(|st| {
            let refs: Vec<&[u8]> = st.data.iter().map(Vec::as_slice).collect();
            let mut out: Vec<&mut [u8]> = st.out[..m].iter_mut().map(Vec::as_mut_slice).collect();
            EcEngine.encode_into(&self.mx, &refs, &mut out).is_ok()
        })
    }
    fn check(&mut self) -> bool {
        let m = usize::from(self.mx.m());
        self.s.iter().all(|st| st.out[..m] == st.parity[..])
    }
    fn logical_bytes(&self) -> u64 {
        self.s
            .iter()
            .map(|st| st.data.iter().map(|f| f.len() as u64).sum::<u64>())
            .sum()
    }
}

struct EcReconstruct {
    mx: ParityMatrix,
    s: Vec<Stripe>,
    lost: Vec<usize>,
}
impl BatchEngine for EcReconstruct {
    fn run(&mut self) -> bool {
        let k = usize::from(self.mx.k());
        let lost = &self.lost;
        self.s.iter_mut().all(|st| {
            let frags: Vec<Option<&[u8]>> = st
                .data
                .iter()
                .chain(&st.parity)
                .enumerate()
                .map(|(i, f)| (!lost.contains(&i)).then_some(f.as_slice()))
                .collect();
            let mut out: Vec<&mut [u8]> = st.out[..k].iter_mut().map(Vec::as_mut_slice).collect();
            let want = if lost.is_empty() {
                Reconstruction::DataPresent
            } else {
                Reconstruction::Rebuilt
            };
            EcEngine.reconstruct_into(&self.mx, &frags, &mut out) == Ok(want)
        })
    }
    fn check(&mut self) -> bool {
        let k = usize::from(self.mx.k());
        self.lost.is_empty() || self.s.iter().all(|st| st.out[..k] == st.data[..])
    }
    fn logical_bytes(&self) -> u64 {
        self.s
            .iter()
            .map(|st| st.data.iter().map(|f| f.len() as u64).sum::<u64>())
            .sum()
    }
}

// ---- harness

struct Opts {
    sizes: Vec<usize>,
    reps: usize,
    min: Duration,
    batch_bytes: usize,
    json: Option<String>,
}

fn opts() -> Opts {
    let mut o = Opts {
        sizes: vec![4 << 10, 64 << 10, 1 << 20, 64 << 20],
        reps: 5,
        min: Duration::from_millis(200),
        batch_bytes: 64 << 20,
        json: None,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let v = args.get(i + 1).cloned().unwrap_or_default();
        match args[i].as_str() {
            "--quick" => {
                o.sizes = vec![4 << 10, 64 << 10];
                o.reps = 1;
                o.min = Duration::from_millis(5);
                o.batch_bytes = 1 << 20;
                i += 1;
                continue;
            }
            "--sizes" => o.sizes = v.split(',').map(|s| s.parse().unwrap()).collect(),
            "--reps" => o.reps = v.parse().unwrap(),
            "--min-ms" => o.min = Duration::from_millis(v.parse().unwrap()),
            "--batch-bytes" => o.batch_bytes = v.parse().unwrap(),
            "--json" => o.json = Some(v),
            other => panic!("unknown argument {other}"),
        }
        i += 2;
    }
    o
}

/// One row's result: logical bytes/s (median, min, max over the repetitions) and the median seconds per pass.
struct Measured {
    median: f64,
    min: f64,
    max: f64,
    secs_per_pass: f64,
}

/// Times `e.run()` over at least `min`, `reps` times; `None` when a check or the run fails (NO DATA).
fn measure(e: &mut dyn BatchEngine, o: &Opts) -> Option<Measured> {
    if !e.run() || !e.check() {
        return None;
    }
    let mut rates = Vec::with_capacity(o.reps);
    let mut per_pass = Vec::with_capacity(o.reps);
    for _ in 0..o.reps {
        let start = Instant::now();
        let mut passes = 0u64;
        while start.elapsed() < o.min {
            if !e.run() {
                return None;
            }
            passes += 1;
        }
        let secs = start.elapsed().as_secs_f64();
        if secs < o.min.as_secs_f64() || passes == 0 {
            return None;
        }
        rates.push(e.logical_bytes() as f64 * passes as f64 / secs);
        per_pass.push(secs / passes as f64);
    }
    if !e.check() {
        return None;
    }
    rates.sort_by(f64::total_cmp);
    per_pass.sort_by(f64::total_cmp);
    Some(Measured {
        median: rates[rates.len() / 2],
        min: rates[0],
        max: rates[rates.len() - 1],
        secs_per_pass: per_pass[per_pass.len() / 2],
    })
}

fn main() -> std::process::ExitCode {
    let o = opts();
    let mut json = String::new();
    let mut no_data = 0usize;
    println!(
        "{:<34} {:>10} {:>14} {:>12} {:>15} {:>12}",
        "row", "size", "content", "median MB/s", "range MB/s", "ns/record"
    );
    for &size in &o.sizes {
        let count = (o.batch_bytes / size).max(1);
        for content in ["incompressible", "compressible"] {
            let recs = batch(size, count, content);
            let mut rows: Vec<(String, Box<dyn BatchEngine>)> = Vec::new();
            if content == "incompressible" {
                rows.push(("none".into(), Box::new(NoneRow(recs.clone()))));
                rows.push(("null".into(), Box::new(NullRow(recs.clone(), recs.clone()))));
                rows.push((
                    "memcpy".into(),
                    Box::new(MemcpyRow(recs.clone(), vec![vec![0; size]; count])),
                ));
                rows.push(("cp011.key-setup".into(), Box::new(KeySetup(count))));
                rows.push((
                    "cp011.seal-in-place".into(),
                    Box::new(AesSeal {
                        plain: recs.clone(),
                        buf: recs.clone(),
                        params: vec![None; count],
                    }),
                ));
                let sealed: Vec<(Vec<u8>, AeadParams)> = recs
                    .iter()
                    .map(|r| {
                        let mut b = r.clone();
                        let p = AesEngine.seal_in_place(key(), NONCE, AAD, &mut b).unwrap();
                        (b, p)
                    })
                    .collect();
                // the copy the open row also pays (restoring the ciphertext), timed alone on the same buffers
                rows.push((
                    "cp011.open-restore-copy".into(),
                    Box::new(MemcpyRow(
                        sealed.iter().map(|(c, _)| c.clone()).collect(),
                        vec![vec![0; size]; count],
                    )),
                ));
                rows.push((
                    "cp011.open-in-place+restore-copy".into(),
                    Box::new(AesOpen {
                        sealed,
                        plain: recs.clone(),
                        buf: vec![vec![0; size]; count],
                    }),
                ));
                for (case, losses) in [
                    ("cauchy-4+2", vec![vec![], vec![0], vec![0, 1]]),
                    ("cauchy-8+3", vec![vec![], vec![0], vec![0, 1]]),
                ] {
                    let mx = matrix(case);
                    rows.push((
                        format!("cp012.{case}.encode-into"),
                        Box::new(EcEncode {
                            mx: mx.clone(),
                            s: stripes(&mx, &recs),
                        }),
                    ));
                    for lost in losses {
                        let name = match lost.len() {
                            0 => "healthy-read".to_owned(),
                            n => format!("reconstruct-{n}-lost"),
                        };
                        rows.push((
                            format!("cp012.{case}.{name}"),
                            Box::new(EcReconstruct {
                                mx: mx.clone(),
                                s: stripes(&mx, &recs),
                                lost,
                            }),
                        ));
                    }
                }
            }
            for (fname, form) in [
                ("block", Lz4Form::Block),
                ("frame-plain", Lz4Form::Frame(FrameChecks::None)),
                (
                    "frame-checked",
                    Lz4Form::Frame(FrameChecks::BlockAndContent),
                ),
            ] {
                // a CP-010 record is at most MAX_LOGICAL_LEN (16 MiB): larger objects are chunked into records first,
                // so the row is not applicable, which is not NO DATA
                if size > MAX_LOGICAL_LEN {
                    println!(
                        "cp010.{fname}.*  {size:>10} {content:>14}  not applicable: above the CP-010 record bound"
                    );
                    let _ = writeln!(
                        json,
                        "{{\"schema\":\"nv-stx.provider-cost.v1\",\"row\":\"cp010.{fname}\",\"size\":{size},\"content\":\"{content}\",\"outcome\":\"not applicable: above the CP-010 record bound\"}}"
                    );
                    continue;
                }
                let need = max_encoded_len(form, size).unwrap();
                rows.push((
                    format!("cp010.{fname}.encode-into"),
                    Box::new(Lz4Encode {
                        form,
                        input: recs.clone(),
                        out: vec![vec![0; need]; count],
                        lens: vec![None; count],
                    }),
                ));
                let encoded: Vec<Vec<u8>> = recs
                    .iter()
                    .map(|r| {
                        let mut out = vec![0; need];
                        match SoftwareCodec.encode_into(form, r, &mut out).unwrap() {
                            EncodedLen::Compressed(n) => out[..n].to_vec(),
                            // an incompressible record is stored raw: decoding it is not a provider call
                            EncodedLen::Incompressible => Vec::new(),
                        }
                    })
                    .collect();
                if encoded.iter().all(|e| !e.is_empty()) {
                    rows.push((
                        format!("cp010.{fname}.decode-into"),
                        Box::new(Lz4Decode {
                            form,
                            encoded,
                            expect: recs.clone(),
                            out: vec![vec![0; size]; count],
                        }),
                    ));
                }
            }
            for (name, mut e) in rows {
                let host = std::env::consts::ARCH;
                match measure(e.as_mut(), &o) {
                    Some(r) => {
                        // per record: the honest unit for rows with no per-byte work (none, null, key setup)
                        let ns_per_record = r.secs_per_pass * 1e9 / count as f64;
                        println!(
                            "{name:<34} {size:>10} {content:>14} {:>12.1} {:>7.0}-{:<7.0} {ns_per_record:>12.1}",
                            r.median / 1e6,
                            r.min / 1e6,
                            r.max / 1e6
                        );
                        let _ = writeln!(
                            json,
                            "{{\"schema\":\"nv-stx.provider-cost.v1\",\"row\":\"{name}\",\"size\":{size},\"content\":\"{content}\",\"records\":{count},\"reps\":{},\"median_bytes_per_s\":{:.0},\"min_bytes_per_s\":{:.0},\"max_bytes_per_s\":{:.0},\"ns_per_record\":{ns_per_record:.1},\"allocation\":\"not measured\",\"arch\":\"{host}\"}}",
                            o.reps, r.median, r.min, r.max
                        );
                    }
                    None => {
                        no_data += 1;
                        println!("{name:<34} {size:>10} {content:>14} {:>12}", "NO DATA");
                        let _ = writeln!(
                            json,
                            "{{\"schema\":\"nv-stx.provider-cost.v1\",\"row\":\"{name}\",\"size\":{size},\"content\":\"{content}\",\"outcome\":\"NO DATA\",\"allocation\":\"not measured\",\"arch\":\"{host}\"}}"
                        );
                    }
                }
            }
        }
    }
    if let Some(p) = &o.json {
        std::fs::write(p, json).unwrap();
    }
    if no_data > 0 {
        println!("{no_data} row(s) NO DATA");
        return std::process::ExitCode::from(2);
    }
    std::process::ExitCode::SUCCESS
}
