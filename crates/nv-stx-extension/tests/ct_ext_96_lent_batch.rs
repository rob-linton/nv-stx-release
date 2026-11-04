//! CT-EXT-96: the lending data-path dispatch of the provisional `CAbiModule` (SEAM-16 0.20 §3.19.4; the XO's D36
//! ruling of 4 November 2026: data-path providers get the caller's buffers, with no module-owned staging copy).
//!
//! This test binary installs the counting allocator, so it counts the **host loader's** allocations on this thread. The
//! provider library is a separate cdylib with its own allocator: its dispatch path is allocation-free by construction
//! (the shim's slice tables live on the stack, `generated.rs` `tr_submit`), which this counter cannot see.
//!
//! Each test loads its own copy of the xor fixture (a new inode is a separate `dlopen` with separate statics), so one
//! test's fail-stop never reaches another. A missing or stale fixture is NO DATA and fails, never a pass.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_extension::providers::cabi::{CAbiError, CAbiModule, LentBatch};
use nv_stx_provider_abi::abi;

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

const XOR: &str = "nv-stx.test.xor.v1";
const T: Duration = Duration::from_secs(2);

/// `<target>/<profile>/examples/lib<name>.so`, checked against cargo's dep-info beside it (the rule of
/// `ct_ext_93_cabi_module.rs`: the library must not be older than any source it was built from).
fn fixture(name: &str) -> PathBuf {
    let me = std::env::current_exe().unwrap();
    let dir = me.parent().and_then(Path::parent).unwrap().join("examples");
    let so = dir.join(format!("lib{name}.so"));
    assert!(
        so.is_file(),
        "NO DATA: {} is missing; build the examples with `cargo test -p nv-stx-extension --features cabi-prototype`",
        so.display()
    );
    let dep_info = [
        dir.join(format!("lib{name}.d")),
        dir.join(format!("{name}.d")),
    ]
    .into_iter()
    .find(|p| p.is_file())
    .unwrap_or_else(|| panic!("NO DATA: no cargo dep-info beside {}", so.display()));
    let text = std::fs::read_to_string(&dep_info).unwrap();
    let joined = text.replace("\\\n", " ");
    let rule = joined.lines().find(|l| !l.trim().is_empty()).unwrap();
    let (_, deps) = rule.split_once(": ").expect("a dep-info rule");
    let built = std::fs::metadata(&so).unwrap().modified().unwrap();
    let mut listed = 0;
    for src in deps.split_whitespace().filter(|s| s.ends_with(".rs")) {
        let t = std::fs::metadata(src).unwrap().modified().unwrap();
        assert!(t <= built, "NO DATA: {} is older than {src}", so.display());
        listed += 1;
    }
    assert!(listed > 1, "harness: the dep-info lists {listed} sources");
    so
}

/// A private copy of the xor fixture, loaded and admitted by its own digest and family.
fn module() -> (CAbiModule, PathBuf) {
    static N: AtomicU32 = AtomicU32::new(0);
    let src = fixture("cabi_fixture");
    let dst = std::env::temp_dir().join(format!(
        "ct-ext-96-{}-{}.so",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::copy(&src, &dst).unwrap();
    let digest = nv_stx_package::sha256(&std::fs::read(&dst).unwrap());
    let m = CAbiModule::load(&File::open(&dst).unwrap(), &digest, XOR, b"").expect("load");
    (m, dst)
}

fn xor(b: &[u8]) -> Vec<u8> {
    b.iter().map(|x| x ^ 0x5A).collect()
}

fn batch(input: &[u8], out_len: usize) -> LentBatch {
    LentBatch {
        inputs: vec![Box::from(input)],
        outputs: vec![vec![0u8; out_len].into_boxed_slice()],
    }
}

fn ptrs(b: &LentBatch) -> (usize, usize) {
    (
        b.inputs[0].as_ptr() as usize,
        b.outputs[0].as_ptr() as usize,
    )
}

/// The counter's positive control: a 4096-byte `Vec` must count.
fn counter_live() -> bool {
    let (v, s) = count(|| vec![0u8; 4096]);
    std::hint::black_box(&v);
    s.allocs >= 1 && s.bytes >= 4096
}

/// CT-EXT-96 PRESERVE and zero copy: a lent batch round-trips and comes back as the caller's own allocations (the
/// provider wrote in place; nothing was swapped or staged), and after one warm-up batch, 100 lent batches allocate
/// nothing in the host. The counter's positive controls run before and after, and the copying `run_batch` over the same
/// bytes does count allocations, so the zero is the lending path's and the test can fail.
#[test]
fn ct_ext_96_a_lent_batch_round_trips_in_place_with_no_host_allocation() {
    let (mut m, path) = module();
    let msg: &[u8] = b"lend me your buffers";
    let b = batch(msg, msg.len());
    let before = ptrs(&b);
    let (b, n) = m.run_batch_lent(b, T).expect("lent batch");
    assert_eq!(n as usize, msg.len());
    assert_eq!(ptrs(&b), before, "the caller gets its own buffers back");
    assert_eq!(&b.outputs[0][..], &xor(msg)[..]);

    assert!(counter_live(), "NO DATA: the counter is not live (before)");
    let (b, stats) = count(|| {
        let mut b = b;
        for _ in 0..100 {
            b = m.run_batch_lent(b, T).expect("lent batch").0;
        }
        b
    });
    assert!(counter_live(), "NO DATA: the counter is not live (after)");
    assert_eq!(
        (stats.allocs, stats.reallocs, stats.bytes),
        (0, 0, 0),
        "the lending path allocated in the host"
    );
    assert_eq!(&b.outputs[0][..], &xor(msg)[..]);

    // the copying path over the same bytes allocates: the counter would have seen staging
    let mut out = vec![0u8; msg.len()];
    let (r, copying) = count(|| m.run_batch(&[msg], &mut [&mut out], T));
    assert_eq!(r, Ok(msg.len() as u32));
    assert!(
        copying.allocs > 0,
        "control: the copying path must allocate"
    );
    drop(m);
    let _ = std::fs::remove_file(&path);
}

/// CT-EXT-96 DENY: every refusal where the provider holds nothing gives the batch back, as the caller's own
/// allocations, and leaves the module usable: an `out_len` above the outputs (`NVSTX_E_INTERNAL`), a provider refusal
/// at submit (an output shorter than its input, `NVSTX_E_LIMIT_EXCEEDED`), and an overflowing deadline
/// (`NVSTX_E_INVALID_ARGUMENT`, nothing submitted). PRESERVE: the next lent batch round-trips.
#[test]
fn ct_ext_96_a_refused_lent_batch_comes_back() {
    let (mut m, path) = module();
    let cases: [(&[u8], usize, Duration, abi::Status); 3] = [
        (b"OVERLEN.", 8, T, abi::NVSTX_E_INTERNAL),
        (
            b"too long for its output",
            4,
            T,
            abi::NVSTX_E_LIMIT_EXCEEDED,
        ),
        (b"HANG....", 8, Duration::MAX, abi::NVSTX_E_INVALID_ARGUMENT),
    ];
    for (input, out_len, timeout, status) in cases {
        let b = batch(input, out_len);
        let before = ptrs(&b);
        let e = m.run_batch_lent(b, timeout).unwrap_err();
        assert_eq!(e.error, CAbiError::Provider(status), "{input:?}");
        let back = e.returned.expect("the batch comes back");
        assert_eq!(ptrs(&back), before, "{input:?}: the caller's own buffers");
        assert!(!m.is_fail_stopped(), "{input:?}");
    }
    let (b, n) = m.run_batch_lent(batch(b"fine", 4), T).expect("PRESERVE");
    assert_eq!((n, &b.outputs[0][..]), (4, &xor(b"fine")[..]));
    drop(m);
    let _ = std::fs::remove_file(&path);
}

/// CT-EXT-96 DENY: a fail-stop during a lent batch (a panic inside `submit_batch`) gives nothing back (`returned:
/// None`): the buffers are leaked, never freed, because the provider may still hold them. "Never freed" is probed
/// safely: a freed block of this size would be handed out again by the allocator, so none of the next same-size
/// allocations may land on a leaked address. The probe's positive control first shows that a freed block of that size
/// *is* reused; without that, the probe could not fail and the run is NO DATA. A later lent batch on the fail-stopped
/// module is refused before the provider is called and comes back untouched (`returned: Some`, the same allocations).
/// PRESERVE: the batch before the panic round-trips (the fixture answers `NVSTX_E_PANIC` for good after it).
#[test]
fn ct_ext_96_a_fail_stop_leaks_the_lent_batch() {
    const SIZE: usize = 777;
    let (mut m, path) = module();
    let (b, n) = m.run_batch_lent(batch(b"before", 6), T).expect("PRESERVE");
    assert_eq!((n, &b.outputs[0][..]), (6, &xor(b"before")[..]));

    let mut input = vec![0u8; SIZE];
    input[..5].copy_from_slice(b"PANIC");
    let b = LentBatch {
        inputs: vec![input.into_boxed_slice()],
        outputs: vec![vec![0u8; SIZE].into_boxed_slice()],
    };
    let (leaked_in, leaked_out) = ptrs(&b);
    let e = m.run_batch_lent(b, T).unwrap_err();
    assert_eq!(e.error, CAbiError::FailStopped);
    assert!(
        e.returned.is_none(),
        "a fail-stopped batch is never returned"
    );
    assert!(m.is_fail_stopped());

    // positive control: a freed block of SIZE is handed out again
    let c = vec![1u8; SIZE].into_boxed_slice();
    let freed = c.as_ptr() as usize;
    drop(c);
    let again = vec![2u8; SIZE].into_boxed_slice();
    assert_eq!(
        again.as_ptr() as usize,
        freed,
        "NO DATA: the allocator does not reuse a freed block of this size, so the probe cannot fail"
    );
    drop(again);
    let probe: Vec<Box<[u8]>> = (0..64)
        .map(|_| vec![3u8; SIZE].into_boxed_slice())
        .collect();
    for p in &probe {
        let a = p.as_ptr() as usize;
        assert!(
            a != leaked_in && a != leaked_out,
            "a leaked lent buffer was freed and reused"
        );
    }
    // DENY, later calls: the fail-stopped module refuses the next lent batch before the provider is called, and the
    // batch comes back as the caller's own allocations, untouched
    let b = batch(b"after", 5);
    let before = ptrs(&b);
    let e = m.run_batch_lent(b, T).unwrap_err();
    assert_eq!(e.error, CAbiError::FailStopped);
    let back = e
        .returned
        .expect("refused before submit, so the batch comes back");
    assert_eq!(ptrs(&back), before, "the caller gets its own buffers back");
    assert_eq!(
        &back.outputs[0][..],
        &[0u8; 5][..],
        "the provider never saw it"
    );
    drop(m);
    let _ = std::fs::remove_file(&path);
}

/// The provider's own report of the buffers it was handed, from the fixture's `ADDR` op: (input, output) addresses.
fn reported(out: &[u8]) -> (usize, usize) {
    let word = |b: &[u8]| usize::try_from(u64::from_le_bytes(b.try_into().unwrap())).unwrap();
    (word(&out[..8]), word(&out[8..16]))
}

/// CT-EXT-96, "in place" by an independent oracle: the provider itself reports the addresses of the input and output
/// it was handed (the fixture's `ADDR` op), and for a lent batch they are exactly the caller's own buffers, on two
/// successive batches, so no staging, not even module-owned staging reused across batches, sits between them. The
/// caller getting its allocations back and the zero-allocation count cannot show that on their own. Positive control:
/// through the copying `run_batch`, the provider reports addresses other than the caller's slices, so the oracle can
/// tell a copy from a loan.
#[test]
fn ct_ext_96_the_provider_works_on_the_callers_own_buffers() {
    let (mut m, path) = module();
    for round in 0..2 {
        let b = batch(b"ADDR", 16);
        let before = ptrs(&b);
        let (b, n) = m.run_batch_lent(b, T).expect("lent ADDR batch");
        assert_eq!(n, 16);
        assert_eq!(
            reported(&b.outputs[0]),
            before,
            "round {round}: the provider was handed the caller's own buffers"
        );
    }
    // control: a copy shows other addresses
    let input: &[u8] = b"ADDR";
    let mut out = vec![0u8; 16];
    let caller = (input.as_ptr() as usize, out.as_ptr() as usize);
    assert_eq!(m.run_batch(&[input], &mut [&mut out], T), Ok(16));
    let (seen_in, seen_out) = reported(&out);
    assert!(
        seen_in != caller.0 && seen_out != caller.1,
        "control: the copying path must hand the provider staged buffers, not the caller's slices"
    );
    drop(m);
    let _ = std::fs::remove_file(&path);
}

/// CT-EXT-96, Debug never prints the payload (SEAM-18 INV-TEL-07): a batch of 2 × 1 MiB inputs and outputs, and a
/// `LentError` carrying it, format in well under 256 bytes (DENY: no buffer contents), and the format still names the
/// buffer counts and byte totals (PRESERVE). The CT-EXT-46 harness formats a `LentError` with `{:?}`; before this rule
/// a 1 MiB × 256 batch printed about 512 MiB of decimal text.
#[test]
fn ct_ext_96_debug_never_prints_the_payload() {
    let mib = 1024 * 1024;
    let b = LentBatch {
        inputs: vec![vec![0xA7u8; mib].into_boxed_slice(); 2],
        outputs: vec![vec![0xA7u8; mib].into_boxed_slice(); 2],
    };
    let plain = format!("{b:?}");
    let pretty = format!("{b:#?}");
    let e = nv_stx_extension::providers::cabi::LentError {
        error: CAbiError::FailStopped,
        returned: Some(b),
    };
    let err = format!("{e:?}");
    for (what, s) in [("plain", &plain), ("pretty", &pretty), ("error", &err)] {
        assert!(s.len() < 256, "{what}: {} bytes: {s}", s.len());
        assert!(
            !s.contains("167"),
            "{what}: a payload byte (0xA7) is printed: {s}"
        );
        assert!(
            s.contains("inputs: 2 buffers / 2097152 bytes")
                && s.contains("outputs: 2 buffers / 2097152 bytes"),
            "{what}: the counts and byte totals are missing: {s}"
        );
    }
    assert!(err.contains("FailStopped"), "{err}");
}
