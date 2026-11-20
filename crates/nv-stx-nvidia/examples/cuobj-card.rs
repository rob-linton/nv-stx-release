//! cuObject server card probe (S0.9 / WP-M0-09 task 3; SEAM-10 §3.7 rule 8, CT-FFI-21, CT-FFI-35): test tooling, not
//! a product binary (SEAM-01 INV-WS-50; never packed).
//!
//! Loads the real-backend shim through the normal admission path (development mode, unsigned development artifact),
//! opens the CUOBJ_SERVER engine on DEVICE bound to ENDPOINT, and runs each case of CASES in order, against the host
//! regions nv-stx4's `cuobject-host-client` exported (their P-5 descriptors):
//!
//!   cuobj-card SHIM.so VENDOR_PINS.toml DEVICE IP:PORT CASES RESULTS
//!
//! CASES lines: `NAME OP LEN NSGE SEED EXPECT DESCRIPTOR`
//! - OP `push`: the card fills LEN bytes with `pattern(SEED, i)` in NSGE local ranges and writes them to the client
//!   (handleGetObject, RDMA WRITE). The host's `verify LEN SEED` is the oracle.
//! - OP `pull`: the card reads LEN bytes of the client's region into NSGE ranges (handlePutObject, RDMA READ) and checks
//!   them against `pattern(SEED, i)` here; the host filled them first (`--source-seed`).
//! - OP `busy`: a 4 KiB push on the token is left outstanding while a second task on the same token is submitted; the
//!   second must be refused BUSY (INV-FFI-32), then the first is reaped.
//! - EXPECT: `ok` (completed with bytes_out == LEN), `limit` (refused LIMIT_EXCEEDED before any vendor call), `busy`,
//!   `fail` (a vendor error completion; nothing may move).
//!
//! RESULTS gets one `NAME OUTCOME` line per case; stdout gets `RESULT NAME OUTCOME EXPECT PASS|FAIL detail`. Exit 0
//! only when every case met its EXPECT. Labels: BF3 development, `host-attached-unqualified-client`; never
//! qualification evidence on its own.
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::expect_used,
    reason = "test tooling: results go to stdout; a broken harness aborts"
)]

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_nvidia::{
    Access, AdmittedArtifact, Completion, ContextConfig, CuObjToken, Engine, EngineConfig,
    FenceMode, NativeContext, NativeError, NodeMode, Op, OwnedBuffer, OwnerTag, Region,
    RegistrableMemory, ShimLibrary, ShimStatus, SignatureState,
};

/// The pattern byte at absolute offset `i`; byte-identical to `providers/cuobject-rdma/examples/common/mod.rs`, which
/// the host client recomputes (an oracle independent of the transfer).
fn pattern(seed: u64, i: u64) -> u8 {
    let x = (i ^ seed.rotate_left(17)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (x >> 56) as u8
}

const OWNER: OwnerTag = OwnerTag(0x5309);
const CHUNK: usize = 1 << 20;
const WAIT: Duration = Duration::from_secs(60);

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

struct Case {
    name: String,
    op: String,
    len: u64,
    nsge: u64,
    seed: u64,
    expect: String,
    descriptor: String,
}

fn parse_cases(path: &Path) -> Vec<Case> {
    let text = std::fs::read_to_string(path).expect("read CASES");
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            assert_eq!(f.len(), 7, "CASES line needs 7 fields: {l}");
            Case {
                name: f[0].to_owned(),
                op: f[1].to_owned(),
                len: f[2].parse().expect("LEN"),
                nsge: f[3].parse().expect("NSGE"),
                seed: f[4].parse().expect("SEED"),
                expect: f[5].to_owned(),
                descriptor: f[6].to_owned(),
            }
        })
        .collect()
}

fn ranges(r: &Region, len: u64, n: u64) -> Vec<nv_stx_nvidia::RangeRef<'_>> {
    let p = len / n;
    (0..n)
        .map(|i| {
            let l = if i + 1 < n { p } else { len - (n - 1) * p };
            r.range(i * p, l).expect("range inside the region")
        })
        .collect()
}

fn fill(r: &mut Region, len: u64, seed: u64) {
    let mut buf = vec![0u8; CHUNK];
    let mut off = 0u64;
    while off < len {
        let n = usize::try_from((len - off).min(CHUNK as u64)).expect("chunk");
        for (k, b) in buf[..n].iter_mut().enumerate() {
            *b = pattern(seed, off + k as u64);
        }
        r.write(off, &buf[..n]).expect("fill");
        off += n as u64;
    }
}

/// The first offset whose byte differs from the pattern, if any.
fn check(r: &mut Region, len: u64, seed: u64) -> Option<u64> {
    let mut buf = vec![0u8; CHUNK];
    let mut off = 0u64;
    while off < len {
        let n = usize::try_from((len - off).min(CHUNK as u64)).expect("chunk");
        r.read(off, &mut buf[..n]).expect("read back");
        if let Some(k) = (0..n).find(|&k| buf[k] != pattern(seed, off + k as u64)) {
            return Some(off + k as u64);
        }
        off += n as u64;
    }
    None
}

/// Polls until the engine has nothing in flight (or WAIT passes) and returns what completed.
fn reap(e: &mut Engine) -> Vec<Completion> {
    let mut out = Vec::new();
    let start = Instant::now();
    while e.in_flight() > 0 && start.elapsed() < WAIT {
        if e.poll(&mut out, 16).expect("poll") == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    out
}

fn refusal(r: &NativeError) -> String {
    match r {
        NativeError::LimitExceeded(_) => "limit".to_owned(),
        NativeError::Call { error, .. } if error.status == ShimStatus::Busy => "busy".to_owned(),
        other => format!("refused:{other:?}").replace(' ', "_"),
    }
}

fn completion(c: &[Completion], len: u64) -> (String, String) {
    match c {
        [Completion::Ok { bytes_out, .. }] if *bytes_out == len => {
            ("ok".to_owned(), format!("bytes_out={bytes_out}"))
        }
        [Completion::Ok { bytes_out, .. }] => {
            ("short".to_owned(), format!("bytes_out={bytes_out}"))
        }
        [
            Completion::Failed {
                status, quiesced, ..
            },
        ] => (
            "fail".to_owned(),
            format!("status={status:?} quiesced={quiesced}"),
        ),
        [] => ("timeout".to_owned(), "no completion".to_owned()),
        many => ("multi".to_owned(), format!("{} completions", many.len())),
    }
}

fn run(e: &mut Engine, dev: &Arc<nv_stx_nvidia::Device>, c: &Case) -> (String, String) {
    let token = match CuObjToken::new(c.descriptor.as_bytes().to_vec()) {
        Ok(t) => t,
        Err(r) => return (refusal(&r), "token".to_owned()),
    };
    let size = usize::try_from(c.len.max(4096)).expect("size");
    let mem: Arc<dyn RegistrableMemory> = Arc::new(OwnedBuffer::new(size).expect("buffer"));
    let mut r = Region::register(dev, mem, Access::LOCAL_RW, OWNER).expect("register");
    if c.op == "busy" {
        fill(&mut r, 4096, c.seed);
        let first = Op::CuObjPush {
            token: &token,
            remote_offset: 0,
            length: 4096,
            local: vec![r.range(0, 4096).expect("range")],
        };
        if let Err(e1) = e.submit(OWNER, 1, first) {
            return (refusal(&e1), "first task refused".to_owned());
        }
        let copy = token.clone();
        let second = Op::CuObjPush {
            token: &copy,
            remote_offset: 0,
            length: 4096,
            local: vec![r.range(0, 4096).expect("range")],
        };
        let out = match e.submit(OWNER, 2, second) {
            Err(r2) => refusal(&r2),
            Ok(_) => "accepted".to_owned(),
        };
        let (first_done, d) = completion(&reap(e), 4096);
        return (out, format!("first:{first_done}:{d}"));
    }
    if c.op == "push" && c.expect != "limit" {
        fill(&mut r, c.len, c.seed);
    }
    let local = ranges(&r, c.len, c.nsge);
    let op = match c.op.as_str() {
        "push" => Op::CuObjPush {
            token: &token,
            remote_offset: 0,
            length: c.len,
            local,
        },
        "pull" => Op::CuObjPull {
            token: &token,
            remote_offset: 0,
            length: c.len,
            local,
        },
        other => return (format!("bad-op:{other}"), String::new()),
    };
    let t0 = Instant::now();
    if let Err(r) = e.submit(OWNER, 10, op) {
        return (refusal(&r), "no vendor call".to_owned());
    }
    let (out, mut detail) = completion(&reap(e), c.len);
    detail = format!("{detail} us={}", t0.elapsed().as_micros());
    if out == "ok" && c.op == "pull" {
        return match check(&mut r, c.len, c.seed) {
            None => ("ok".to_owned(), format!("{detail} verify=ok")),
            Some(at) => (
                "mismatch".to_owned(),
                format!("{detail} verify=first_diff@{at}"),
            ),
        };
    }
    (out, detail)
}

fn main() -> std::process::ExitCode {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 7 {
        eprintln!("usage: cuobj-card SHIM.so VENDOR_PINS.toml DEVICE IP:PORT CASES RESULTS");
        return std::process::ExitCode::from(2);
    }
    let shim = PathBuf::from(&a[1]);
    let bytes = std::fs::read(&shim).expect("read shim");
    let pins = sha256(&std::fs::read(&a[2]).expect("read vendor pins"));
    let art = AdmittedArtifact {
        path: shim,
        sha256: sha256(&bytes),
        signature: SignatureState::UnsignedDevelopment,
        vendor_pins_digest: pins,
    };
    let lib = ShimLibrary::load(&art, NodeMode::Development).expect("development load");
    let info = lib.build_info();
    println!(
        "SHIM abi={}.{} sha256={}",
        info.abi_major,
        info.abi_minor,
        art.sha256
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let ctx = NativeContext::create(
        lib,
        ContextConfig {
            development_mode: true,
            on_fail_stop: nv_stx_nvidia::FailStopPolicy::Latch, // a harness observes the latch
            ..ContextConfig::default()
        },
    )
    .expect("context");
    let dev = ctx.open_device(&a[3]).expect("device");
    let endpoint: SocketAddr = a[4].parse().expect("IP:PORT");
    let mut eng = match Engine::open_cuobj_server(&dev, EngineConfig::default(), endpoint) {
        Ok(e) => e,
        Err(e) => {
            println!("OPEN FAILED {e:?}");
            return std::process::ExitCode::from(3);
        }
    };
    println!("OPEN ok device={} endpoint={endpoint}", a[3]);
    let mut results = std::fs::File::create(&a[6]).expect("RESULTS");
    let mut all = true;
    for c in parse_cases(Path::new(&a[5])) {
        let (outcome, detail) = run(&mut eng, &dev, &c);
        let pass = outcome == c.expect;
        all &= pass;
        println!(
            "RESULT {} {} {} {} {}",
            c.name,
            outcome,
            c.expect,
            if pass { "PASS" } else { "FAIL" },
            detail
        );
        writeln!(results, "{} {}", c.name, outcome).expect("write RESULTS");
    }
    // a vendor error completion is never QUIESCED (SEAM-10 S30): whatever it pins is released only by a fence
    if eng.in_flight() > 0 {
        println!("FENCE stop: {:?}", eng.fence(FenceMode::Stop));
    }
    println!("DONE {}", if all { "PASS" } else { "FAIL" });
    if all {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    }
}
