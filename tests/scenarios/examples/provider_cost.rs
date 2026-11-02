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
//! - Allocation is not measured (`"allocation": "not measured"` on every row, never 0) until this example adopts
//!   nv-stx's `nv-stx-alloc-count` (#341, SEAM-01 ruling, 2 Nov 2026); the caller-buffer calls are allocation-free by
//!   their shape (they return no owned buffer), which review and the sentinel tests check.
//! - Harness health: every row checks its result before and after timing (round trip, or equality with the expected
//!   bytes) and must run for at least `--min-ms`; a row that fails either is NO DATA, prints no number, and the run
//!   exits 2. Numbers from a shared workstation or builder are indicative only; the published figures come from the
//!   generic-host beds, labelled with their evidence class.
//!
//! - Line rate (operator ruling, 2 Nov 2026): every provider row also reports `line_pct`, `cores_for_95` and the
//!   `below_95`/`below_90` flags against each `--line-gbit` rate, and prints `nv-stx-provider-cost-below-95:` when it
//!   is under 95 % (`single-core` at `--threads 1`, `all-cores` above). The T2 definition is
//!   `tests/benchmarks/d36-raw-s3/t2/PREREGISTRATION.md`.
//!
//! Usage: `cargo run --release -p nv-stx-scenarios --example provider_cost -- [--quick] [--sizes 4096,1048576]
//! [--reps 5] [--min-ms 200] [--batch-bytes N] [--json FILE] [--rows none,null,cp011] [--seed N] [--threads N]
//! [--pair <row> --pairs N] [--hold DIR --hold-max-s N] [--line-gbit 37.5,100]`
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
    EncodeScratch, EncodedLen, FrameChecks, Lz4Form, MAX_LOGICAL_LEN, SoftwareCodec,
    max_encoded_len,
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

/// A batch of `count` records of `size` bytes, record `i` from `seed + i` (`--seed`, recorded on every row).
fn batch(size: usize, count: usize, content: &str, seed: u64) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| match content {
            "compressible" => compressible(size, seed.wrapping_add(i as u64)),
            _ => seeded(size, seed.wrapping_add(i as u64)),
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
    /// The worker's reusable block hash table, as the data path holds one (allocated once, before timing).
    scratch: EncodeScratch,
}
impl BatchEngine for Lz4Encode {
    fn run(&mut self) -> bool {
        for ((i, o), l) in self.input.iter().zip(&mut self.out).zip(&mut self.lens) {
            match SoftwareCodec.encode_into_with(self.form, i, o, &mut self.scratch) {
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
    /// Row-name prefixes to run (`--rows none,null,cp011`); empty runs every row.
    rows: Vec<String>,
    /// First record seed (`--seed`); record `i` of thread `t` uses `seed + t * 1_000_000 + i`.
    seed: u64,
    /// Worker threads per row (`--threads`), each on its own batch; rates are summed over a common window.
    threads: usize,
    /// `--pair <row>`: alternate `null` and this row `--pairs` times (T2 paired design); `--pair null` is the A/A.
    pair: Option<String>,
    pairs: usize,
    /// `--hold <dir>`: wait at `ready`/`go` before timing and at `done`/`release` after it (host-facts snapshots).
    hold: Option<std::path::PathBuf>,
    hold_max: Duration,
    /// Nominal network line rates in decimal Gbit/s (`--line-gbit`, default 37.5 and 100): the ceiling view.
    line_gbit: Vec<f64>,
    /// Measured line rates in Gbit/s (`--line-measured-gbit`, from T0/T1's iperf3 at 32 flows on the same bed pair):
    /// the basis the operator ruling's 95 % judgement uses. Empty when none is given.
    line_measured_gbit: Vec<f64>,
}

fn opts() -> Opts {
    let mut o = Opts {
        sizes: vec![4 << 10, 64 << 10, 1 << 20, 64 << 20],
        reps: 5,
        min: Duration::from_millis(200),
        batch_bytes: 64 << 20,
        json: None,
        rows: Vec::new(),
        seed: 7,
        threads: 1,
        pair: None,
        pairs: 10,
        hold: None,
        hold_max: Duration::from_secs(120),
        line_gbit: vec![37.5, 100.0],
        line_measured_gbit: Vec::new(),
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
            "--rows" => o.rows = v.split(',').map(str::to_owned).collect(),
            "--seed" => o.seed = v.parse().unwrap(),
            "--threads" => o.threads = v.parse::<usize>().unwrap().max(1),
            "--pair" => o.pair = Some(v),
            "--pairs" => o.pairs = v.parse::<usize>().unwrap().max(2),
            "--hold" => o.hold = Some(v.into()),
            "--hold-max-s" => o.hold_max = Duration::from_secs(v.parse().unwrap()),
            "--line-gbit" => o.line_gbit = v.split(',').map(|s| s.parse().unwrap()).collect(),
            "--line-measured-gbit" => {
                o.line_measured_gbit = v.split(',').map(|s| s.parse().unwrap()).collect();
            }
            other => panic!("unknown argument {other}"),
        }
        i += 2;
    }
    o
}

/// Writes `<dir>/<mark>` and waits (bounded) for `<dir>/<go>`; `false` on a timeout. `t2.sh` takes a host-facts
/// snapshot between the two, while this process is alive, so the before and after snapshots see the same pid.
fn hold(dir: &std::path::Path, mark: &str, go: &str, max: Duration) -> bool {
    std::fs::write(dir.join(mark), b"").unwrap();
    println!("nv-stx-provider-cost-hold: {mark}");
    let start = Instant::now();
    while start.elapsed() < max {
        if dir.join(go).exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

// ---- known-answer gate (before any timing; nv-stx2's stage E "Known-answer checks precede timing")

const CP010_VECTORS: &str =
    include_str!("../../../schemas/records/fixtures/ext/cp-010/lz4-records.v1.txt");
const CP011_VECTORS: &str =
    include_str!("../../../schemas/records/fixtures/ext/cp-011/aes-256-gcm-records.v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The `key = value` blocks of a vector file.
fn blocks(text: &str) -> Vec<Vec<(&str, &str)>> {
    text.split("\n\n")
        .map(|b| {
            b.lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split_once(" = "))
                .collect::<Vec<_>>()
        })
        .filter(|b| !b.is_empty())
        .collect()
}

fn field<'a>(b: &[(&str, &'a str)], k: &str) -> Option<&'a str> {
    b.iter().find(|(n, _)| *n == k).map(|(_, v)| *v)
}

/// The three providers against their independent vectors: CP-010 decodes liblz4's block blob of `text-4k`, CP-011
/// seals the first Python `cryptography` vector to its ciphertext and tag, CP-012 encodes the ISO/IEC 18004 Annex I
/// data to its published codewords. A failure names the provider; nothing is timed after it.
fn known_answers() -> Result<(), &'static str> {
    known_answers_from(CP010_VECTORS, CP011_VECTORS, EC_VECTORS)
}

/// [`known_answers`] over the given vector texts (a unit test feeds corrupted copies).
fn known_answers_from(cp010: &str, cp011: &str, cp012: &str) -> Result<(), &'static str> {
    let lz = blocks(cp010);
    let plain = lz
        .iter()
        .find(|b| field(b, "case") == Some("text-4k"))
        .and_then(|b| field(b, "plaintext"))
        .map(unhex)
        .ok_or("cp010")?;
    let reference = lz
        .iter()
        .find(|b| field(b, "vector") == Some("block/text-4k"))
        .and_then(|b| field(b, "reference"))
        .map(unhex)
        .ok_or("cp010")?;
    let mut out = vec![0u8; plain.len()];
    if SoftwareCodec
        .decode_into(Lz4Form::Block, &reference, &mut out)
        .is_err()
        || out != plain
    {
        return Err("cp010");
    }
    let v = blocks(cp011).into_iter().next().ok_or("cp011")?;
    let get = |k| field(&v, k).map(unhex).ok_or("cp011");
    let (k, n, aad, pt, ct, tag) = (
        get("key")?,
        get("nonce")?,
        get("aad")?,
        get("plaintext")?,
        get("ciphertext")?,
        get("tag")?,
    );
    let mut buf = pt.clone();
    let key = UnboundKey::new(&AES_256_GCM, &k).map_err(|_| "cp011")?;
    let nonce: [u8; 12] = n.try_into().map_err(|_| "cp011")?;
    let p = AesEngine
        .seal_in_place(key, nonce, &aad, &mut buf)
        .map_err(|_| "cp011")?;
    if buf != ct || p.tag[..] != tag[..] {
        return Err("cp011");
    }
    let qr = blocks(cp012)
        .into_iter()
        .find(|b| field(b, "case") == Some("qr-1m-annex-i"))
        .ok_or("cp012")?;
    let list = |k| -> Vec<Vec<u8>> { field(&qr, k).unwrap_or("").split(',').map(unhex).collect() };
    let (data, published) = (list("data"), list("parity"));
    let mx = matrix("qr-1m-annex-i");
    let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let mut parity = vec![vec![0u8; 1]; published.len()];
    let mut out: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
    if EcEngine.encode_into(&mx, &refs, &mut out).is_err() || parity != published {
        return Err("cp012");
    }
    Ok(())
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

/// Times every engine of `es` (one per thread) over a common window, `reps` times: logical bytes/s summed over the
/// threads. One engine is [`measure`]. `None` when a check or a run fails (NO DATA).
fn measure_threads(es: &mut [Box<dyn BatchEngine + Send>], o: &Opts) -> Option<Measured> {
    if es.len() == 1 {
        return measure(es[0].as_mut(), o);
    }
    for e in es.iter_mut() {
        if !e.run() || !e.check() {
            return None;
        }
    }
    let mut rates = Vec::with_capacity(o.reps);
    let mut per_pass = Vec::with_capacity(o.reps);
    for _ in 0..o.reps {
        let barrier = std::sync::Barrier::new(es.len());
        let results: Vec<Option<(u64, f64, u64)>> = std::thread::scope(|s| {
            let handles: Vec<_> = es
                .iter_mut()
                .map(|e| {
                    let barrier = &barrier;
                    s.spawn(move || {
                        barrier.wait();
                        let start = Instant::now();
                        let mut passes = 0u64;
                        while start.elapsed() < o.min {
                            if !e.run() {
                                return None;
                            }
                            passes += 1;
                        }
                        Some((passes, start.elapsed().as_secs_f64(), e.logical_bytes()))
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let results: Option<Vec<(u64, f64, u64)>> = results.into_iter().collect();
        let results = results?;
        let window = results.iter().map(|r| r.1).fold(0.0, f64::max);
        let bytes: f64 = results.iter().map(|r| r.0 as f64 * r.2 as f64).sum();
        let passes: u64 = results.iter().map(|r| r.0).sum();
        if window < o.min.as_secs_f64() || passes == 0 {
            return None;
        }
        rates.push(bytes / window);
        per_pass.push(window * es.len() as f64 / passes as f64);
    }
    for e in es.iter_mut() {
        if !e.check() {
            return None;
        }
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

type Rows = Vec<(String, Box<dyn BatchEngine + Send>)>;

/// Two-sided 95 % Student t critical values for 1..=30 degrees of freedom (then 1.96).
const T95: [f64; 30] = [
    12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160,
    2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056,
    2.052, 2.048, 2.045, 2.042,
];

/// Mean, 95 % t confidence interval and median of the per-pair relative differences.
fn paired_ci(d: &[f64]) -> (f64, f64, f64, f64) {
    let n = d.len() as f64;
    let mean = d.iter().sum::<f64>() / n;
    let var = d.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / (n - 1.0);
    let t = T95.get(d.len() - 2).copied().unwrap_or(1.96);
    let half = t * (var / n).sqrt();
    let mut s = d.to_vec();
    s.sort_by(f64::total_cmp);
    (mean, mean - half, mean + half, s[s.len() / 2])
}

/// The row's policy fields for its JSON line: provider (the name's first segment), operation (the rest), size and
/// content. Within a pair both sides share everything but the provider.
fn policy(name: &str, size: usize, content: &str) -> String {
    let (provider, op) = name.split_once('.').unwrap_or((name, "-"));
    format!(
        "\"stage\":\"E\",\"policy\":{{\"provider\":\"{provider}\",\"op\":\"{op}\",\"size\":{size},\"content\":\"{content}\"}}{}",
        minio_field(name)
    )
}

/// D37 (operator, 2 Nov 2026: MinIO is the comparator): a provider row states its MinIO counterpart explicitly. Stage E
/// times one provider in process, per core; MinIO has no per-provider in-process stage tool (D37 names "crypto per
/// core" as such a stage), so the row says so and is kept. The matched MinIO arms (SSE, compression, erasure layout)
/// are end to end, in T2-delta. The baselines and the A/A carry no field.
fn minio_field(name: &str) -> &'static str {
    if name.starts_with("cp0") {
        ",\"minio\":\"no MinIO equivalent: stage E is an in-process per-provider figure; the matched MinIO arm is end to end in T2-delta\""
    } else {
        ""
    }
}

/// The row against one network line rate (operator ruling, 2 Nov 2026 17:3x: "≥ 95 % of network line rate for large
/// objects; below 90 % is a defect to chase"). `rate` is the row's logical bytes/s with `threads` threads; the line rate
/// is decimal Gbit/s on the raw link. Returns the share of line rate in percent, the cores a linear per-core estimate
/// needs for 95 %, and the below-95 % and below-90 % flags.
/// The A/A rule (nv-stx2's review of #364): `null` against `null` passes when the paired 95 % CI lies inside ±2 % and
/// |median| ≤ 2 %. It scores precision: a tight CI that excludes 0 by a tiny real offset passes, and a wide CI fails.
fn aa_noisy(ci_low: f64, ci_high: f64, median: f64) -> bool {
    ci_low < -0.02 || ci_high > 0.02 || median.abs() > 0.02
}

fn line_view(rate: f64, threads: usize, gbit: f64) -> (f64, u64, bool, bool) {
    let line = gbit * 1e9 / 8.0;
    let pct = rate / line * 100.0;
    let per_core = rate / threads as f64;
    let cores = if per_core > 0.0 {
        (0.95 * line / per_core).ceil() as u64
    } else {
        u64::MAX
    };
    (pct, cores, pct < 95.0, pct < 90.0)
}

fn main() -> std::process::ExitCode {
    let o = opts();
    let mut json = String::new();
    let mut no_data = 0usize;
    // no timing before the known answers hold (nv-stx2's stage E rule)
    if let Err(p) = known_answers() {
        println!("nv-stx-provider-cost-nodata: known-answer {p}");
        return std::process::ExitCode::from(2);
    }
    if let Some(dir) = &o.hold
        && !hold(dir, "ready", "go", o.hold_max)
    {
        println!("nv-stx-provider-cost-nodata: hold ready/go timed out");
        return std::process::ExitCode::from(2);
    }
    let host = std::env::consts::ARCH;
    let wanted =
        |name: &str| o.rows.is_empty() || o.rows.iter().any(|p| name.starts_with(p.as_str()));
    println!(
        "{:<34} {:>10} {:>14} {:>12} {:>15} {:>12}",
        "row", "size", "content", "median MB/s", "range MB/s", "ns/record"
    );
    let mut paired_any = false;
    for &size in &o.sizes {
        let count = (o.batch_bytes / size).max(1);
        for content in ["incompressible", "compressible"] {
            if let Some(target) = &o.pair {
                // T2's paired design: null and the target alternate, each pair on its own fresh batches
                let side = |name: &str, t: usize| -> Option<Box<dyn BatchEngine + Send>> {
                    let seed = o.seed.wrapping_add(t as u64 * 1_000_000);
                    build_rows(size, count, content, seed, &|n| n == name, &mut Vec::new())
                        .into_iter()
                        .next()
                        .map(|(_, e)| e)
                };
                let sides = |name: &str| -> Option<Vec<Box<dyn BatchEngine + Send>>> {
                    (0..o.threads).map(|t| side(name, t)).collect()
                };
                let (Some(mut a), Some(mut b)) = (sides("null"), sides(target)) else {
                    continue;
                };
                paired_any = true;
                let mut diffs = Vec::with_capacity(o.pairs);
                for p in 0..o.pairs {
                    let first_null = p % 2 == 0;
                    let (ra, rb) = if first_null {
                        let ra = measure_threads(&mut a, &o);
                        (ra, measure_threads(&mut b, &o))
                    } else {
                        let rb = measure_threads(&mut b, &o);
                        (measure_threads(&mut a, &o), rb)
                    };
                    let (Some(ra), Some(rb)) = (ra, rb) else {
                        no_data += 1;
                        println!("nv-stx-provider-cost-nodata: pair {target} {size} {content} {p}");
                        break;
                    };
                    let rel = (rb.median - ra.median) / ra.median;
                    diffs.push(rel);
                    let _ = writeln!(
                        json,
                        "{{\"schema\":\"nv-stx.provider-cost.v1\",\"pair\":{p},\"order\":\"{}\",\"row\":\"{target}\",{},\"seed\":{},\"threads\":{},\"null_bytes_per_s\":{:.0},\"row_bytes_per_s\":{:.0},\"null_ns_per_record\":{:.1},\"row_ns_per_record\":{:.1},\"rel_diff\":{rel:.6},\"allocation\":\"not measured\",\"arch\":\"{host}\"}}",
                        if first_null {
                            "null-first"
                        } else {
                            "row-first"
                        },
                        policy(target, size, content),
                        o.seed,
                        o.threads,
                        ra.median,
                        rb.median,
                        ra.secs_per_pass * 1e9 / count as f64,
                        rb.secs_per_pass * 1e9 / count as f64,
                    );
                }
                if diffs.len() == o.pairs {
                    let (mean, lo, hi, median) = paired_ci(&diffs);
                    println!(
                        "pair {target} vs null {size:>10} {content:>14}  mean {:+.2} % (95 % CI {:+.2} .. {:+.2} %), median {:+.2} %",
                        mean * 100.0,
                        lo * 100.0,
                        hi * 100.0,
                        median * 100.0
                    );
                    let noisy = target == "null" && aa_noisy(lo, hi, median);
                    if noisy {
                        no_data += 1;
                        println!("nv-stx-provider-cost-aa-noisy: {size} {content}");
                    }
                    let _ = writeln!(
                        json,
                        "{{\"schema\":\"nv-stx.provider-cost.v1\",\"summary\":\"pair\",\"row\":\"{target}\",{},\"seed\":{},\"threads\":{},\"pairs\":{},\"mean_rel_diff\":{mean:.6},\"ci95_low\":{lo:.6},\"ci95_high\":{hi:.6},\"median_rel_diff\":{median:.6},\"aa_noisy\":{noisy},\"arch\":\"{host}\"}}",
                        policy(target, size, content),
                        o.seed,
                        o.threads,
                        o.pairs
                    );
                }
                continue;
            }
            let mut na = Vec::new();
            let mut per_thread: Vec<Rows> = (0..o.threads)
                .map(|t| {
                    let seed = o.seed.wrapping_add(t as u64 * 1_000_000);
                    build_rows(size, count, content, seed, &wanted, &mut na)
                })
                .collect();
            na.dedup();
            for (row, note) in &na {
                println!("{row}.*  {size:>10} {content:>14}  {note}");
                let _ = writeln!(
                    json,
                    "{{\"schema\":\"nv-stx.provider-cost.v1\",\"row\":\"{row}\",\"size\":{size},\"content\":\"{content}\",\"outcome\":\"{note}\"}}"
                );
            }
            let names: Vec<String> = per_thread[0].iter().map(|(n, _)| n.clone()).collect();
            let mut engines: Vec<Vec<Box<dyn BatchEngine + Send>>> =
                names.iter().map(|_| Vec::new()).collect();
            for rows in per_thread.drain(..) {
                for (i, (_, e)) in rows.into_iter().enumerate() {
                    engines[i].push(e);
                }
            }
            for (name, mut es) in names.into_iter().zip(engines) {
                match measure_threads(&mut es, &o) {
                    Some(r) => {
                        // per record: the honest unit for rows with no per-byte work (none, null, key setup)
                        let ns_per_record = r.secs_per_pass * 1e9 / count as f64;
                        println!(
                            "{name:<34} {size:>10} {content:>14} {:>12.1} {:>7.0}-{:<7.0} {ns_per_record:>12.1}",
                            r.median / 1e6,
                            r.min / 1e6,
                            r.max / 1e6
                        );
                        // the line-rate view for provider rows: not the baselines, key setup (no data-path bytes) or
                        // the restore copy (harness work); `open-in-place+restore-copy` keeps its copy, so its view is
                        // a lower bound on open's rate. One thread is the single-core view, more the all-cores view
                        let scope = if o.threads == 1 {
                            "single-core"
                        } else {
                            "all-cores"
                        };
                        let mut lines = Vec::new();
                        if name.starts_with("cp0")
                            && name != "cp011.key-setup"
                            && name != "cp011.open-restore-copy"
                        {
                            let nominal = o.line_gbit.iter().map(|g| (*g, "nominal"));
                            let measured = o.line_measured_gbit.iter().map(|g| (*g, "measured"));
                            for (g, basis) in nominal.chain(measured) {
                                let (pct, cores, b95, b90) = line_view(r.median, o.threads, g);
                                if b95 {
                                    println!(
                                        "nv-stx-provider-cost-below-95: {name} {size} {g}G {scope} {basis}"
                                    );
                                }
                                lines.push(format!(
                                    "{{\"gbit\":{g},\"basis\":\"{basis}\",\"scope\":\"{scope}\",\"line_pct\":{pct:.2},\"cores_for_95\":{cores},\"below_95\":{b95},\"below_90\":{b90}}}"
                                ));
                            }
                        }
                        let _ = writeln!(
                            json,
                            "{{\"schema\":\"nv-stx.provider-cost.v1\",\"row\":\"{name}\",\"size\":{size},\"content\":\"{content}\",{},\"seed\":{},\"threads\":{},\"records\":{count},\"reps\":{},\"median_bytes_per_s\":{:.0},\"min_bytes_per_s\":{:.0},\"max_bytes_per_s\":{:.0},\"ns_per_record\":{ns_per_record:.1},\"line\":[{}],\"allocation\":\"not measured\",\"arch\":\"{host}\"}}",
                            policy(&name, size, content),
                            o.seed,
                            o.threads,
                            o.reps,
                            r.median,
                            r.min,
                            r.max,
                            lines.join(",")
                        );
                    }
                    None => {
                        no_data += 1;
                        println!("{name:<34} {size:>10} {content:>14} {:>12}", "NO DATA");
                        println!("nv-stx-provider-cost-nodata: {name} {size} {content}");
                        let _ = writeln!(
                            json,
                            "{{\"schema\":\"nv-stx.provider-cost.v1\",\"row\":\"{name}\",\"size\":{size},\"content\":\"{content}\",\"outcome\":\"NO DATA\",\"allocation\":\"not measured\",\"arch\":\"{host}\"}}"
                        );
                    }
                }
            }
        }
    }
    if o.pair.is_some() && !paired_any {
        no_data += 1;
        println!("nv-stx-provider-cost-nodata: the pair target names no row");
    }
    if let Some(dir) = &o.hold
        && !hold(dir, "done", "release", o.hold_max)
    {
        println!("nv-stx-provider-cost-hold: done/release timed out (results kept)");
    }
    if let Some(p) = &o.json {
        std::fs::write(p, json).unwrap();
    }
    println!("nv-stx-provider-cost-done");
    if no_data > 0 {
        println!("{no_data} row(s) NO DATA");
        return std::process::ExitCode::from(2);
    }
    std::process::ExitCode::SUCCESS
}

/// Every row for one (size, content) on its own batch, keeping the rows `keep` accepts; `na` collects the rows that do
/// not apply at this size (with the reason), which are not NO DATA.
fn build_rows(
    size: usize,
    count: usize,
    content: &str,
    seed: u64,
    keep: &dyn Fn(&str) -> bool,
    na: &mut Vec<(String, String)>,
) -> Rows {
    let recs = batch(size, count, content, seed);
    let mut rows: Rows = Vec::new();
    // build an engine only for a kept row: a 64 MiB row per thread is large, so unkept rows cost nothing
    macro_rules! add {
        ($name:expr, $engine:expr) => {{
            let name: String = $name.into();
            if keep(&name) {
                rows.push((name, Box::new($engine)));
            }
        }};
    }
    // the baselines exist for both content classes, so every provider row has a `null` partner on the same policy
    // (CP-010's compressible rows included); the copy and identity costs do not depend on the bytes
    add!("none", NoneRow(recs.clone()));
    add!("null", NullRow(recs.clone(), recs.clone()));
    add!(
        "memcpy",
        MemcpyRow(recs.clone(), vec![vec![0; size]; count])
    );
    if content == "incompressible" {
        add!("cp011.key-setup", KeySetup(count));
        add!(
            "cp011.seal-in-place",
            AesSeal {
                plain: recs.clone(),
                buf: recs.clone(),
                params: vec![None; count],
            }
        );
        if keep("cp011.open-restore-copy") || keep("cp011.open-in-place+restore-copy") {
            let sealed: Vec<(Vec<u8>, AeadParams)> = recs
                .iter()
                .map(|r| {
                    let mut b = r.clone();
                    let p = AesEngine.seal_in_place(key(), NONCE, AAD, &mut b).unwrap();
                    (b, p)
                })
                .collect();
            // the copy the open row also pays (restoring the ciphertext), timed alone on the same buffers
            add!(
                "cp011.open-restore-copy",
                MemcpyRow(
                    sealed.iter().map(|(c, _)| c.clone()).collect(),
                    vec![vec![0; size]; count],
                )
            );
            add!(
                "cp011.open-in-place+restore-copy",
                AesOpen {
                    sealed,
                    plain: recs.clone(),
                    buf: vec![vec![0; size]; count],
                }
            );
        }
        for (case, losses) in [
            ("cauchy-4+2", vec![vec![], vec![0], vec![0, 1]]),
            ("cauchy-8+3", vec![vec![], vec![0], vec![0, 1]]),
        ] {
            let mx = matrix(case);
            add!(
                format!("cp012.{case}.encode-into"),
                EcEncode {
                    mx: mx.clone(),
                    s: stripes(&mx, &recs),
                }
            );
            for lost in losses {
                let name = match lost.len() {
                    0 => "healthy-read".to_owned(),
                    n => format!("reconstruct-{n}-lost"),
                };
                add!(
                    format!("cp012.{case}.{name}"),
                    EcReconstruct {
                        mx: mx.clone(),
                        s: stripes(&mx, &recs),
                        lost,
                    }
                );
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
            if keep(&format!("cp010.{fname}.encode-into")) {
                na.push((
                    format!("cp010.{fname}"),
                    "not applicable: above the CP-010 record bound".to_owned(),
                ));
            }
            continue;
        }
        let need = max_encoded_len(form, size).unwrap();
        add!(
            format!("cp010.{fname}.encode-into"),
            Lz4Encode {
                form,
                input: recs.clone(),
                out: vec![vec![0; need]; count],
                lens: vec![None; count],
                scratch: EncodeScratch::new(),
            }
        );
        if keep(&format!("cp010.{fname}.decode-into")) {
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
                add!(
                    format!("cp010.{fname}.decode-into"),
                    Lz4Decode {
                        form,
                        encoded,
                        expect: recs.clone(),
                        out: vec![vec![0; size]; count],
                    }
                );
            }
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::{
        CP010_VECTORS, CP011_VECTORS, EC_VECTORS, aa_noisy, known_answers_from, line_view,
        paired_ci, policy,
    };

    /// `text` with the first hex digit of `key`'s value after `anchor` changed (0 to 1, anything else to 0).
    fn flip(text: &str, anchor: &str, key: &str) -> String {
        let a = text.find(anchor).unwrap();
        let at = a + text[a..].find(key).unwrap() + key.len();
        let new = if &text[at..=at] == "0" { "1" } else { "0" };
        format!("{}{new}{}", &text[..at], &text[at + 1..])
    }

    /// DENY: one corrupted digit in any provider's known answer stops the gate and names that provider; PRESERVE: the
    /// committed vectors pass.
    #[test]
    fn the_known_answer_gate_refuses_a_corrupted_vector_and_passes_the_committed_ones() {
        assert_eq!(
            known_answers_from(CP010_VECTORS, CP011_VECTORS, EC_VECTORS),
            Ok(())
        );
        let lz = flip(CP010_VECTORS, "vector = block/text-4k", "reference = ");
        assert_eq!(
            known_answers_from(&lz, CP011_VECTORS, EC_VECTORS),
            Err("cp010")
        );
        let aes = flip(CP011_VECTORS, "ciphertext = ", "ciphertext = ");
        assert_eq!(
            known_answers_from(CP010_VECTORS, &aes, EC_VECTORS),
            Err("cp011")
        );
        let ec = flip(EC_VECTORS, "case = qr-1m-annex-i", "parity = ");
        assert_eq!(
            known_answers_from(CP010_VECTORS, CP011_VECTORS, &ec),
            Err("cp012")
        );
    }

    #[test]
    fn line_view_matches_hand_computed_cases() {
        // 10.5 GB/s on one core at 100 Gbit/s (12.5 GB/s): 84 %, 2 cores for 95 % (11.875 / 10.5), flagged both ways
        let (pct, cores, b95, b90) = line_view(10.5e9, 1, 100.0);
        assert!((pct - 84.0).abs() < 1e-9);
        assert_eq!((cores, b95, b90), (2, true, true));
        // 13 GB/s: 104 %, one core, no flag
        let (pct, cores, b95, b90) = line_view(13e9, 1, 100.0);
        assert!((pct - 104.0).abs() < 1e-9);
        assert_eq!((cores, b95, b90), (1, false, false));
        // 4.6 GB/s at 37.5 Gbit/s (4.6875 GB/s): 98.13 %, one core, no flag
        let (pct, cores, b95, _) = line_view(4.6e9, 1, 37.5);
        assert!((pct - 98.133_333).abs() < 1e-3);
        assert_eq!((cores, b95), (1, false));
        // 24 GB/s on 4 threads at 100 Gbit/s: 192 %, 6 GB/s per core so 2 cores for 95 %
        let (pct, cores, b95, _) = line_view(24e9, 4, 100.0);
        assert!((pct - 192.0).abs() < 1e-9);
        assert_eq!((cores, b95), (2, false));
        // between 90 and 95 %: below 95 only
        let (_, _, b95, b90) = line_view(11.5e9, 1, 100.0);
        assert_eq!((b95, b90), (true, false));
    }

    /// D37: every provider row (and its pair lines, through `policy`) names its MinIO counterpart; the baselines and
    /// the A/A's `null` do not claim one.
    #[test]
    fn provider_rows_state_their_minio_counterpart_and_baselines_do_not() {
        for p in [
            "cp010.block.encode-into",
            "cp011.seal-in-place",
            "cp012.cauchy-8+3.healthy-read",
        ] {
            assert!(
                policy(p, 4096, "incompressible").contains("\"minio\":\"no MinIO equivalent"),
                "{p}"
            );
        }
        for b in ["none", "null", "memcpy"] {
            assert!(!policy(b, 4096, "incompressible").contains("minio"), "{b}");
        }
    }

    /// PRESERVE: a CI inside ±2 % passes, including a tight one that excludes 0 (a tiny real offset); DENY: a CI
    /// reaching past ±2 % on either side, or a median beyond 2 %, is noisy.
    #[test]
    fn the_aa_rule_scores_precision() {
        assert!(!aa_noisy(-0.01, 0.015, 0.002));
        assert!(!aa_noisy(0.001, 0.004, 0.0025));
        assert!(!aa_noisy(-0.02, 0.02, 0.0));
        assert!(aa_noisy(-0.0201, 0.01, 0.0));
        assert!(aa_noisy(-0.01, 0.0201, 0.0));
        assert!(aa_noisy(-0.01, 0.01, 0.021));
        assert!(aa_noisy(-0.5, 0.4, 0.0));
    }

    #[test]
    fn paired_ci_matches_a_hand_computed_interval() {
        // differences 1, 2, 3: mean 2, sd 1, n 3, t(2) = 4.303, half-width 4.303 / sqrt(3) = 2.4843
        let (mean, lo, hi, median) = paired_ci(&[1.0, 2.0, 3.0]);
        assert!((mean - 2.0).abs() < 1e-12 && (median - 2.0).abs() < 1e-12);
        assert!((lo - (2.0 - 2.484_29)).abs() < 1e-4 && (hi - (2.0 + 2.484_29)).abs() < 1e-4);
    }
}
