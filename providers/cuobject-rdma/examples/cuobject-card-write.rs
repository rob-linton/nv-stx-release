//! Test tooling (SEAM-01 INV-WS-50; never packed): the server half of the R2 provider run on the card. Reads the
//! client's P-5 descriptor from the first stdin line, then writes `--len` bytes of the deterministic pattern into the
//! client's region through [`CuObjectRdma`], in `--window`-byte writes at running offsets (what the lb's `DirectSink`
//! does with a GET body), each awaited before the next.
//!
//! `cuobject-card-write --device mlx5_2 --port 1 --gid-index 1 --len 16777216 --window 1048576 --seed 7 < desc`
//!
//! Prints one `written` line (bytes, writes, elapsed) or one `error` line; exit 0 only when every write completed.
//! Development evidence only: the elapsed time is not a throughput claim (R4 measures, with MinIO beside it, D37).
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Instant;

use nv_stx_cuobject_rdma::{Config, CuObjectRdma, Descriptor, DirectClientWriter};

/// The pattern byte at absolute offset `i` (the host client recomputes it: an oracle independent of the transfer).
fn pattern(seed: u64, i: u64) -> u8 {
    let x = (i ^ seed.rotate_left(17)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (x >> 56) as u8
}

struct Unpark(std::thread::Thread);
impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::park();
    }
}

/// The provider's diagnostics on stderr, one line per event at INFO and above, spans not recorded. Written against
/// `tracing`'s own `Subscriber` trait: `tracing-subscriber` is confined to nv-stx-lb and nv-stx-storage
/// (dependency-policy.toml, INV-WS-57), as in nv-stx-agent's log sink.
struct StderrLog;

struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        if field.name() == "message" {
            let _ = write!(self.0, " {value:?}");
        } else {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }
}

impl tracing::Subscriber for StderrLog {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = Fields(format!(
            "{} {}:",
            event.metadata().level(),
            event.metadata().target()
        ));
        event.record(&mut line);
        eprintln!("{}", line.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn arg<T: std::str::FromStr>(args: &[String], name: &str) -> Option<T> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
}

fn main() -> std::process::ExitCode {
    // the provider's diagnostics (status, vendor_err, errno) on stderr, INFO and above
    if tracing::subscriber::set_global_default(StderrLog).is_err() {
        eprintln!("cuobject-card-write: no stderr log (a subscriber is already set)");
    }
    let args: Vec<String> = std::env::args().collect();
    let (Some(device), Some(port), Some(gid_index), Some(len), Some(window), Some(seed)) = (
        arg::<String>(&args, "--device"),
        arg::<u8>(&args, "--port"),
        arg::<u8>(&args, "--gid-index"),
        arg::<u64>(&args, "--len"),
        arg::<usize>(&args, "--window"),
        arg::<u64>(&args, "--seed"),
    ) else {
        eprintln!(
            "usage: cuobject-card-write --device D --port P --gid-index G --len N --window W --seed S < descriptor"
        );
        return std::process::ExitCode::from(2);
    };
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        println!("error stdin");
        return std::process::ExitCode::from(2);
    }
    let Ok(d) = Descriptor::parse(line.trim_end().as_bytes()) else {
        println!("error descriptor refused");
        return std::process::ExitCode::from(1);
    };
    let p = match CuObjectRdma::open(Config::new(device, port, gid_index)) {
        Ok(p) => p,
        Err(e) => {
            println!("error open {e}");
            return std::process::ExitCode::from(1);
        }
    };
    let t0 = Instant::now();
    let (mut off, mut writes) = (0u64, 0u64);
    while off < len {
        let n = window
            .min(usize::try_from(len - off).unwrap_or(window))
            .max(1);
        let bytes: Vec<u8> = (off..off + n as u64).map(|i| pattern(seed, i)).collect();
        if let Err(e) = block_on(p.write(&d, off, bytes)) {
            println!("error write at {off}: {e:?}");
            return std::process::ExitCode::from(1);
        }
        off += n as u64;
        writes += 1;
    }
    println!(
        "written bytes={off} writes={writes} window={window} elapsed_us={}",
        t0.elapsed().as_micros()
    );
    std::process::ExitCode::SUCCESS
}
