//! Allowlisted `unsafe` module `ffi` (schemas/workspace/unsafe-allowlist.toml): the only place this crate calls the
//! shim's function table. Every unsafe block has one unsafe operation and a `// SAFETY:` comment with the four
//! clauses ownership, bounds, aliasing and lifetime (SEAM-10 INV-FFI-11, §3.15). The table's members are
//! `extern "C"` and never unwind (the shim contains every exception, INV-FFI-01; Rust imports never use
//! "C-unwind", INV-FFI-02), and ABI v1 has no native-to-Rust callback (INV-FFI-03).

use core::mem::{size_of, zeroed};

use nv_stx_nvidia_sys::bindings_v1::{
    nvstx_api_v1_t, nvstx_build_info_t, nvstx_ctx_config_t, nvstx_dev_info_t, nvstx_engine_caps_t,
    nvstx_error_detail_t, nvstx_handle_t, nvstx_name_t,
};

use crate::status::ShimStatus;

/// A failed shim call: status and the detail record (message text is shim-authored, address-free).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallError {
    pub status: ShimStatus,
    pub message_id: u32,
    pub vendor_component: u32,
    pub message: String,
}

fn detail() -> nvstx_error_detail_t {
    // SAFETY: ownership: a local value; bounds: all-zero bytes are a valid nvstx_error_detail_t (integers and a
    // char array); aliasing: no reference exists yet; lifetime: a local.
    let mut d: nvstx_error_detail_t = unsafe { zeroed() };
    d.struct_size = size_of::<nvstx_error_detail_t>() as u32;
    d
}

fn check(raw: i32, d: &nvstx_error_detail_t) -> Result<(), CallError> {
    let status = ShimStatus::from_raw(raw);
    if status.is_success() {
        return Ok(());
    }
    let bytes: Vec<u8> = d
        .message
        .iter()
        .take_while(|c| **c != 0)
        // `c_char` is i8 on x86_64 and u8 on aarch64: a byte reinterpretation, not an `as` cast, so the conversion
        // is the same on both and clippy's `unnecessary_cast` cannot fire on either target.
        .map(|c| u8::from_ne_bytes(c.to_ne_bytes()))
        .collect();
    Err(CallError {
        status,
        message_id: d.message_id,
        vendor_component: d.vendor_component,
        message: String::from_utf8_lossy(&bytes).into_owned(),
    })
}

fn absent(member: &str) -> CallError {
    CallError {
        status: ShimStatus::Unsupported,
        message_id: 0,
        vendor_component: 0,
        message: format!("function table has no member {member}"),
    }
}

pub(crate) fn build_info(t: &nvstx_api_v1_t) -> Result<nvstx_build_info_t, CallError> {
    let f = t.build_info.ok_or_else(|| absent("build_info"))?;
    // SAFETY: ownership: a local; bounds: zero is valid for every field; aliasing: none yet; lifetime: a local.
    let mut out: nvstx_build_info_t = unsafe { zeroed() };
    out.hdr.struct_size = size_of::<nvstx_build_info_t>() as u32;
    let mut d = detail();
    // SAFETY: ownership: `out` and `d` are locals the shim writes; bounds: their struct_size fields state their full
    // sizes, which bound every shim write (§3.3); aliasing: the only references are these two &mut; lifetime: both
    // outlive the call, which retains no pointer.
    let st = unsafe { f(&mut out, &mut d) };
    check(st, &d).map(|()| out)
}

pub(crate) fn ctx_create(
    t: &nvstx_api_v1_t,
    cfg: &nvstx_ctx_config_t,
) -> Result<nvstx_handle_t, CallError> {
    let f = t.ctx_create.ok_or_else(|| absent("ctx_create"))?;
    let mut h = nvstx_handle_t { raw: 0 };
    let mut d = detail();
    // SAFETY: ownership: `cfg` is borrowed, `h` and `d` are locals; bounds: `cfg.hdr.struct_size` was set by the
    // caller to the full struct size, `h` is one handle, `d` states its size; aliasing: `cfg` is read-only, the two
    // &mut are unique; lifetime: all outlive the call, which retains no pointer (the shim copies the config).
    let st = unsafe { f(cfg, &mut h, &mut d) };
    check(st, &d).map(|()| h)
}

pub(crate) fn ctx_destroy(t: &nvstx_api_v1_t, h: nvstx_handle_t) -> Result<(), CallError> {
    let f = t.ctx_destroy.ok_or_else(|| absent("ctx_destroy"))?;
    let mut d = detail();
    // SAFETY: ownership: `h` is a value, `d` a local; bounds: `d` states its size; aliasing: unique &mut;
    // lifetime: `d` outlives the call.
    let st = unsafe { f(h, &mut d) };
    check(st, &d)
}

pub(crate) fn dev_enumerate(
    t: &nvstx_api_v1_t,
    ctx: nvstx_handle_t,
    allow: &[nvstx_name_t],
    cap: u32,
) -> Result<Vec<nvstx_dev_info_t>, CallError> {
    let f = t.dev_enumerate.ok_or_else(|| absent("dev_enumerate"))?;
    // SAFETY: ownership: a local; bounds: zero is valid for every field; aliasing: none yet; lifetime: a local.
    let blank: nvstx_dev_info_t = unsafe { zeroed() };
    let mut out = vec![blank; cap as usize];
    let mut n = 0u32;
    let mut d = detail();
    let n_allow = u32::try_from(allow.len()).map_err(|_| absent("allowlist length"))?;
    // SAFETY: ownership: `allow` is borrowed read-only, `out`, `n` and `d` are locals; bounds: the shim reads
    // `n_allow` names and writes at most `cap` entries, which is `out.len()`; aliasing: `allow` is shared, the
    // &mut are unique; lifetime: all outlive the call, which retains no pointer.
    let st = unsafe {
        f(
            ctx,
            allow.as_ptr(),
            n_allow,
            out.as_mut_ptr(),
            cap,
            &mut n,
            &mut d,
        )
    };
    check(st, &d)?;
    out.truncate(n.min(cap) as usize);
    Ok(out)
}

pub(crate) fn dev_open(
    t: &nvstx_api_v1_t,
    ctx: nvstx_handle_t,
    name: &nvstx_name_t,
) -> Result<nvstx_handle_t, CallError> {
    let f = t.dev_open.ok_or_else(|| absent("dev_open"))?;
    let mut h = nvstx_handle_t { raw: 0 };
    let mut d = detail();
    // SAFETY: ownership: `name` borrowed, `h`/`d` locals; bounds: one name, one handle, `d` sized; aliasing: shared
    // read of `name`, unique &mut; lifetime: all outlive the call.
    let st = unsafe { f(ctx, name, 0, &mut h, &mut d) };
    check(st, &d).map(|()| h)
}

pub(crate) fn dev_capabilities(
    t: &nvstx_api_v1_t,
    dev: nvstx_handle_t,
) -> Result<Vec<nvstx_engine_caps_t>, CallError> {
    let f = t
        .dev_capabilities
        .ok_or_else(|| absent("dev_capabilities"))?;
    const CAP: u32 = 8; // engine kinds 1..=8 (§3.7)
    // SAFETY: ownership: a local; bounds: zero is valid for every field; aliasing: none yet; lifetime: a local.
    let blank: nvstx_engine_caps_t = unsafe { zeroed() };
    let mut out = vec![blank; CAP as usize];
    let mut n = 0u32;
    let mut d = detail();
    // SAFETY: ownership: locals; bounds: at most CAP entries written into a CAP-entry vector; aliasing: unique &mut;
    // lifetime: all outlive the call.
    let st = unsafe { f(dev, out.as_mut_ptr(), CAP, &mut n, &mut d) };
    check(st, &d)?;
    out.truncate(n.min(CAP) as usize);
    Ok(out)
}

pub(crate) fn dev_close(t: &nvstx_api_v1_t, dev: nvstx_handle_t) -> Result<(), CallError> {
    let f = t.dev_close.ok_or_else(|| absent("dev_close"))?;
    let mut d = detail();
    // SAFETY: ownership: `d` local; bounds: sized; aliasing: unique; lifetime: outlives the call.
    let st = unsafe { f(dev, &mut d) };
    check(st, &d)
}

// ---------------------------------------------------------------- part B3b (plan R1): regions, engines, tasks

/// Memory a device may access once registered (SEAM-10 §3.14). Declared here because an `unsafe trait` is unsafe
/// code, and `ffi` is this crate's only allowlisted unsafe module (S16).
///
/// # Safety
///
/// Implementors guarantee that `as_ptr()..as_ptr()+len()` is a single mapping that stays mapped, unmoved and not
/// reused for any other purpose while any clone of the `Arc` holding it lives, that it is not inherited by child
/// processes (`MADV_DONTFORK` applied by the allocator), and that its bytes are not accessed other than through the
/// `Region` it is registered as (the crate refuses an overlapping second registration in the same context).
pub unsafe trait RegistrableMemory: Send + Sync + 'static {
    fn as_ptr(&self) -> core::ptr::NonNull<u8>;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A zeroed heap buffer aligned to the system page size, for tests and tooling (production memory comes from CP-015 `native_mem`).
/// Its bytes are reachable only through [`crate::Region::read`] and [`crate::Region::write`].
pub struct OwnedBuffer {
    ptr: core::ptr::NonNull<u8>,
    layout: std::alloc::Layout,
}

/// The smallest alignment a buffer gets (and the fallback if the page size cannot be read).
const MIN_PAGE: usize = 4096;

/// The system page size, at least [`MIN_PAGE`], read once. A buffer must start on a page of the running kernel: on a
/// 64 KiB-page kernel a 4096-aligned start makes `madvise` fail (EINVAL) and a registration pin one page more than
/// its length implies (WP-M0-09 task 2, the memlock budget).
fn page_size() -> usize {
    static PAGE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *PAGE.get_or_init(|| {
        // SAFETY: ownership: no memory crosses the call; bounds: a constant name argument; aliasing: none, sysconf
        // only reads process-wide configuration; lifetime: nothing outlives the call.
        let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(v)
            .ok()
            .filter(|p| p.is_power_of_two())
            .map_or(MIN_PAGE, |p| p.max(MIN_PAGE))
    })
}

impl OwnedBuffer {
    /// `len` bytes (at least 1), aligned to the system page size. `None` if the size is invalid or the allocation
    /// fails.
    pub fn new(len: usize) -> Option<Self> {
        let layout = std::alloc::Layout::from_size_align(len.max(1), page_size()).ok()?;
        // SAFETY: ownership: the allocation is owned by the returned value and freed only in Drop; bounds: `layout`
        // has a nonzero size; aliasing: fresh memory, no reference exists; lifetime: until Drop.
        let raw = unsafe { std::alloc::alloc_zeroed(layout) };
        let ptr = core::ptr::NonNull::new(raw)?;
        // SAFETY: ownership: our allocation; bounds: exactly `layout.size()` bytes from a page-aligned start;
        // aliasing: madvise does not access the bytes; lifetime: the mapping lives until Drop.
        let rc = unsafe { libc::madvise(raw.cast(), layout.size(), libc::MADV_DONTFORK) };
        if rc != 0 {
            // Best effort (a heap allocation may share pages with other data); recorded, not fatal.
            tracing::debug!(
                len = layout.size(),
                "MADV_DONTFORK not applied to the test buffer"
            );
        }
        Some(Self { ptr, layout })
    }
}

impl Drop for OwnedBuffer {
    fn drop(&mut self) {
        // SAFETY: ownership: allocated in `new` with this exact layout and freed once, here; bounds: the whole
        // allocation; aliasing: no `Arc` clone remains (Drop of the last owner), and a registered region always
        // holds a clone, so the shim no longer references it; lifetime: ends here.
        unsafe { std::alloc::dealloc(self.ptr.as_ptr(), self.layout) }
    }
}

// SAFETY: ownership: the allocation is owned by this value alone; bounds: no thread-affine state, only a pointer and
// a layout; aliasing: moving the value moves sole ownership; lifetime: freed exactly once, in Drop, on any thread.
unsafe impl Send for OwnedBuffer {}
// SAFETY: ownership: shared references never free or reallocate; bounds: `&self` exposes only the address and the
// length; aliasing: byte access goes through `Region::read`/`write`, which take `&mut Region` and refuse while a task
// pins the region; lifetime: the allocation outlives every shared reference.
unsafe impl Sync for OwnedBuffer {}

// SAFETY: ownership: the `Arc` holding this value owns the single allocation, freed only when the last clone drops;
// bounds: `as_ptr()..as_ptr()+len()` is exactly `layout.size()` bytes of that allocation; aliasing: the crate refuses
// an overlapping second registration and exposes the bytes only through `Region`; lifetime: the mapping never moves
// and stays valid while any clone lives (MADV_DONTFORK attempted at allocation, best effort, as documented above).
unsafe impl RegistrableMemory for OwnedBuffer {
    fn as_ptr(&self) -> core::ptr::NonNull<u8> {
        self.ptr
    }
    fn len(&self) -> usize {
        self.layout.size()
    }
}

/// Copies `out.len()` bytes from `mem` at `off`. The caller (Region) guarantees bounds and that no task pins the
/// memory (so no device write can race this read).
pub(crate) fn copy_out(mem: &dyn RegistrableMemory, off: usize, out: &mut [u8]) {
    debug_assert!(off.checked_add(out.len()).is_some_and(|e| e <= mem.len()));
    let from = mem.as_ptr().as_ptr().wrapping_add(off); // in bounds: off + len <= mem.len()
    // SAFETY: ownership: `mem` is borrowed for the call; bounds: Region checked off+len <= mem.len(); aliasing: no
    // task pins the region and Region is borrowed &mut, so nothing writes the source concurrently, and `out` is a
    // distinct Rust buffer; lifetime: `mem` outlives the call.
    unsafe { core::ptr::copy_nonoverlapping(from, out.as_mut_ptr(), out.len()) }
}

/// Copies `src` into `mem` at `off` (same caller guarantees as [`copy_out`]).
pub(crate) fn copy_in(mem: &dyn RegistrableMemory, off: usize, src: &[u8]) {
    debug_assert!(off.checked_add(src.len()).is_some_and(|e| e <= mem.len()));
    let to = mem.as_ptr().as_ptr().wrapping_add(off); // in bounds: off + len <= mem.len()
    // SAFETY: ownership: `mem` borrowed; bounds: off+len <= mem.len() checked by Region; aliasing: no task pins the
    // region (no device access) and Region is &mut (no other CPU access); `src` is a distinct buffer; lifetime: `mem`
    // outlives the call.
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), to, src.len()) }
}

pub(crate) fn region_register(
    t: &nvstx_api_v1_t,
    dev: nvstx_handle_t,
    mem: &dyn RegistrableMemory,
    access: u32,
    owner: u64,
) -> Result<nvstx_handle_t, CallError> {
    let f = t.region_register.ok_or_else(|| absent("region_register"))?;
    let mut h = nvstx_handle_t { raw: 0 };
    let mut d = detail();
    // SAFETY: ownership: the memory is owned by an `Arc` the caller keeps alive for as long as the registration
    // (RegionInner); bounds: exactly mem.len() bytes from mem.as_ptr() (RegistrableMemory contract); aliasing: the
    // shim records the address and accesses it only for tasks the caller submits; lifetime: `h`/`d` locals.
    let st = unsafe {
        f(
            dev,
            mem.as_ptr().as_ptr().cast(),
            mem.len() as u64,
            access,
            owner,
            &mut h,
            &mut d,
        )
    };
    check(st, &d).map(|()| h)
}

/// The one-handle calls (`region_deregister`, `region_rekey`, `engine_close`, `cancel`).
fn handle_call(
    f: Option<unsafe extern "C" fn(nvstx_handle_t, *mut nvstx_error_detail_t) -> i32>,
    name: &str,
    h: nvstx_handle_t,
) -> Result<(), CallError> {
    let f = f.ok_or_else(|| absent(name))?;
    let mut d = detail();
    // SAFETY: ownership: `d` local; bounds: sized; aliasing: unique; lifetime: outlives the call.
    let st = unsafe { f(h, &mut d) };
    check(st, &d)
}

pub(crate) fn region_deregister(t: &nvstx_api_v1_t, r: nvstx_handle_t) -> Result<(), CallError> {
    handle_call(t.region_deregister, "region_deregister", r)
}

pub(crate) fn region_rekey(t: &nvstx_api_v1_t, r: nvstx_handle_t) -> Result<(), CallError> {
    handle_call(t.region_rekey, "region_rekey", r)
}

pub(crate) fn engine_close(t: &nvstx_api_v1_t, e: nvstx_handle_t) -> Result<(), CallError> {
    handle_call(t.engine_close, "engine_close", e)
}

pub(crate) fn cancel(t: &nvstx_api_v1_t, task: nvstx_handle_t) -> Result<(), CallError> {
    handle_call(t.cancel, "cancel", task)
}

pub(crate) fn region_relabel(
    t: &nvstx_api_v1_t,
    r: nvstx_handle_t,
    owner: u64,
) -> Result<(), CallError> {
    let f = t.region_relabel.ok_or_else(|| absent("region_relabel"))?;
    let mut d = detail();
    // SAFETY: ownership: `d` local; bounds: sized; aliasing: unique; lifetime: outlives the call.
    let st = unsafe { f(r, owner, &mut d) };
    check(st, &d)
}

pub(crate) fn engine_open(
    t: &nvstx_api_v1_t,
    dev: nvstx_handle_t,
    kind: u32,
    cfg: &nv_stx_nvidia_sys::bindings_v1::nvstx_engine_config_t,
) -> Result<nvstx_handle_t, CallError> {
    let f = t.engine_open.ok_or_else(|| absent("engine_open"))?;
    let mut h = nvstx_handle_t { raw: 0 };
    let mut d = detail();
    // SAFETY: ownership: `cfg` borrowed, `h`/`d` locals; bounds: one config, one handle; aliasing: shared read of
    // `cfg`, unique &mut; lifetime: all outlive the call.
    let st = unsafe { f(dev, kind, cfg, &mut h, &mut d) };
    check(st, &d).map(|()| h)
}

/// Submits `op`, whose `src`/`dst` point at `ranges` (the caller builds both; the shim copies them during the call).
pub(crate) fn submit(
    t: &nvstx_api_v1_t,
    engine: nvstx_handle_t,
    op: &nv_stx_nvidia_sys::bindings_v1::nvstx_op_t,
) -> Result<nvstx_handle_t, CallError> {
    let f = t.submit.ok_or_else(|| absent("submit"))?;
    let mut h = nvstx_handle_t { raw: 0 };
    let mut d = detail();
    // SAFETY: ownership: `op` and the range arrays it points at are owned by the caller's frame for the whole call
    // (the shim copies what it keeps); bounds: op.src/op.dst hold exactly n_src/n_dst ranges (built from Vecs of that
    // length) and every range was bounds-checked in Rust (INV-FFI-05); aliasing: shared reads; lifetime: the frame
    // outlives the call.
    let st = unsafe { f(engine, op, &mut h, &mut d) };
    check(st, &d).map(|()| h)
}

pub(crate) fn poll(
    t: &nvstx_api_v1_t,
    engine: nvstx_handle_t,
    max: u32,
) -> Result<Vec<nv_stx_nvidia_sys::bindings_v1::nvstx_completion_t>, CallError> {
    let f = t.poll.ok_or_else(|| absent("poll"))?;
    // SAFETY: ownership: a local; bounds: all-zero bytes are a valid completion (integers and arrays); aliasing:
    // none yet; lifetime: a local.
    let blank: nv_stx_nvidia_sys::bindings_v1::nvstx_completion_t = unsafe { zeroed() };
    let mut out = vec![blank; max as usize];
    let mut n = 0u32;
    let mut d = detail();
    // SAFETY: ownership: locals; bounds: at most `max` entries written into a `max`-entry vector; aliasing: unique
    // &mut; lifetime: all outlive the call.
    let st = unsafe { f(engine, out.as_mut_ptr(), max, &mut n, &mut d) };
    check(st, &d)?;
    out.truncate(n.min(max) as usize);
    Ok(out)
}

pub(crate) fn engine_fence(
    t: &nvstx_api_v1_t,
    engine: nvstx_handle_t,
    mode: u32,
) -> (
    Result<(), CallError>,
    nv_stx_nvidia_sys::bindings_v1::nvstx_fence_result_t,
) {
    // SAFETY: ownership: a local; bounds: zero is valid for every field; aliasing: none yet; lifetime: a local.
    let mut r: nv_stx_nvidia_sys::bindings_v1::nvstx_fence_result_t = unsafe { zeroed() };
    r.hdr.struct_size = size_of::<nv_stx_nvidia_sys::bindings_v1::nvstx_fence_result_t>() as u32;
    r.hdr.struct_version = 1;
    let Some(f) = t.engine_fence else {
        return (Err(absent("engine_fence")), r);
    };
    let mut d = detail();
    // SAFETY: ownership: locals; bounds: `r` sized as its struct_size says; aliasing: unique &mut; lifetime: outlive
    // the call.
    let st = unsafe { f(engine, mode, &mut r, &mut d) };
    (check(st, &d), r)
}

/// Ends the process now with `status` (S0.9 task 5, `FailStopPolicy::ExitProcess`): `_exit(2)`, the `exit_group`
/// system call, never `exit(3)`. `exit(3)` (and `std::process::exit`, which calls it) runs the atexit handlers and C++
/// static destructors of every loaded library, the dlopen'ed shim and the vendor libraries included, on this thread
/// while the process's other threads keep running. Such a destructor may free, unmap or deregister buffers that a
/// device may still be writing, and it races every thread still inside the shim. `_exit` runs no user-space teardown:
/// the kernel stops every thread, then the driver releases the device contexts, then the address space goes. So
/// quarantined memory is unmapped only after the process is gone (SEAM-10 §3.9, quarantine release by process exit
/// plus driver cleanup). The caller writes its log line first: stderr is unbuffered, and stdout is flushed here.
pub(crate) fn exit_process(status: u8) -> ! {
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    // SAFETY: ownership: no Rust value is used after the call, which never returns; bounds: a status of 0..=255, as
    // the kernel takes; aliasing: none, no pointer is passed; lifetime: every mapping, quarantined ones included, lives
    // until the kernel tears the address space down after all threads are stopped.
    unsafe { libc::_exit(i32::from(status)) }
}

/// `CLOCK_MONOTONIC` in nanoseconds (task 2a part ii, plan R3: `CapabilityReport::observed_monotonic_ns`). An error,
/// never a made-up zero, if the clock cannot be read.
pub(crate) fn monotonic_ns() -> Result<u64, std::io::Error> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ownership: `ts` is a local the call writes; bounds: exactly one timespec; aliasing: a unique &mut for
    // the call only; lifetime: `ts` outlives the call.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let secs = u64::try_from(ts.tv_sec)
        .map_err(|_| std::io::Error::other("negative monotonic seconds"))?;
    let nanos = u64::try_from(ts.tv_nsec)
        .map_err(|_| std::io::Error::other("negative monotonic nanoseconds"))?;
    secs.checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(nanos))
        .ok_or_else(|| std::io::Error::other("monotonic clock overflow"))
}

/// A pure-Rust mock function table (SEAM-10 §3.19 Miri row; plan R5): runs in `cargo test --workspace` without the
/// CMake-built shim. Behaviour is set per test through the atomics below. Unit tests only.
#[cfg(test)]
pub(crate) mod mock {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use nv_stx_nvidia_sys::bindings_v1::{
        NVSTX_CF_QUIESCED, nvstx_completion_t, nvstx_counter_t, nvstx_detail_t,
        nvstx_engine_config_t, nvstx_fence_result_t, nvstx_op_t, nvstx_status_t,
    };

    pub(crate) static ABI_MAJOR: AtomicU32 = AtomicU32::new(1);
    pub(crate) static FLAGS: AtomicU32 = AtomicU32::new(2); // NULL_BACKEND
    pub(crate) static PINS_BYTE: AtomicU32 = AtomicU32::new(7);
    pub(crate) static DMA_SUPPORT: AtomicU32 = AtomicU32::new(4); // SIMULATED
    pub(crate) static CTX_DESTROYED: AtomicU32 = AtomicU32::new(0);
    pub(crate) static OPEN_DEVICES: AtomicU32 = AtomicU32::new(0);

    unsafe extern "C" fn build_info(
        out: *mut nvstx_build_info_t,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        // SAFETY: ownership: `out` points to the caller's local (ffi::build_info); bounds: one struct, sized by the
        // caller; aliasing: the caller passes a unique &mut; lifetime: valid for this call only, not retained.
        let o = unsafe { &mut *out };
        o.abi_major = ABI_MAJOR.load(Ordering::SeqCst) as u16;
        o.abi_minor = 0;
        o.build_flags = FLAGS.load(Ordering::SeqCst);
        o.vendor_pins_digest = [PINS_BYTE.load(Ordering::SeqCst) as u8; 32];
        // The mock stands for a shim built at the current seam version (SEAM-10 0.2: taken from the constant, so a
        // version bump never leaves the mock behind; the test that reads it holds the constant to the catalogue).
        for (i, b) in crate::SEAM_VERSION
            .bytes()
            .take(o.seam_version.len() - 1)
            .enumerate()
        {
            o.seam_version[i] = b as core::ffi::c_char;
        }
        0
    }
    unsafe extern "C" fn ctx_create(
        _c: *const nvstx_ctx_config_t,
        out: *mut nvstx_handle_t,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        // SAFETY: ownership: caller's local handle; bounds: one handle; aliasing: unique &mut; lifetime: this call.
        unsafe { (*out).raw = 0x0100_0000_0000_0001 };
        0
    }
    unsafe extern "C" fn ctx_destroy(
        _h: nvstx_handle_t,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        CTX_DESTROYED.fetch_add(1, Ordering::SeqCst);
        0
    }
    unsafe extern "C" fn dev_enumerate(
        _c: nvstx_handle_t,
        allow: *const nvstx_name_t,
        n_allow: u32,
        out: *mut nvstx_dev_info_t,
        cap: u32,
        n_out: *mut u32,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        // SAFETY: ownership: caller's slice; bounds: `n_allow` names as passed by ffi::dev_enumerate; aliasing:
        // shared read; lifetime: this call.
        let names = unsafe { core::slice::from_raw_parts(allow, n_allow as usize) };
        let wanted = names.iter().any(|n| {
            n.name[..6] == [b'm', b'o', b'c', b'k', b'0', 0].map(|b| b as core::ffi::c_char)
        });
        // SAFETY: ownership: caller's counter; bounds: one u32; aliasing: unique; lifetime: this call.
        unsafe { *n_out = u32::from(wanted) };
        if wanted && cap >= 1 {
            // SAFETY: ownership: caller's vector of `cap` entries; bounds: index 0 < cap; aliasing: unique; lifetime: this call.
            let o = unsafe { &mut *out };
            o.name[..5].copy_from_slice(&b"mock0".map(|b| b as core::ffi::c_char));
            o.link_layer = 1;
        }
        0
    }
    unsafe extern "C" fn dev_open(
        _c: nvstx_handle_t,
        _n: *const nvstx_name_t,
        _f: u64,
        out: *mut nvstx_handle_t,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        OPEN_DEVICES.fetch_add(1, Ordering::SeqCst);
        // SAFETY: ownership: caller's local handle; bounds: one handle; aliasing: unique; lifetime: this call.
        unsafe { (*out).raw = 0x0200_0000_0000_0001 };
        0
    }
    unsafe extern "C" fn dev_capabilities(
        _h: nvstx_handle_t,
        out: *mut nvstx_engine_caps_t,
        cap: u32,
        n_out: *mut u32,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        // SAFETY: ownership: caller's vector of `cap` (8) entries; bounds: two entries written, cap >= 8; aliasing:
        // unique; lifetime: this call.
        let o = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
        o[0].engine_kind = 4; // DOCA_DMA
        o[0].support = DMA_SUPPORT.load(Ordering::SeqCst);
        o[0].max_task_bytes = 1 << 20;
        o[1].engine_kind = 1; // DOCA_EC
        o[1].support = 2; // NOT_IMPLEMENTED
        // SAFETY: ownership: caller's counter; bounds: one u32; aliasing: unique; lifetime: this call.
        unsafe { *n_out = 2 };
        0
    }
    unsafe extern "C" fn dev_close(_h: nvstx_handle_t, _d: *mut nvstx_detail_t) -> nvstx_status_t {
        OPEN_DEVICES.fetch_sub(1, Ordering::SeqCst);
        0
    }
    unsafe extern "C" fn busy(_h: nvstx_handle_t, d: *mut nvstx_detail_t) -> nvstx_status_t {
        // SAFETY: ownership: caller's detail record; bounds: struct_size checked by the writer below; aliasing:
        // unique; lifetime: this call.
        let dd = unsafe { &mut *d };
        dd.message_id = 19;
        dd.message[0] = b'b' as core::ffi::c_char;
        -23 // NVSTX_E_BUSY
    }
    #[allow(dead_code)]
    unsafe extern "C" fn unused_counters(
        _h: nvstx_handle_t,
        _o: *mut nvstx_counter_t,
        _c: u32,
        _n: *mut u32,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        0
    }

    pub(crate) fn table() -> nvstx_api_v1_t {
        // SAFETY: ownership: a local; bounds: zero is valid (u32 fields and Option<fn> = None); aliasing: none;
        // lifetime: a local returned by value.
        let mut t: nvstx_api_v1_t = unsafe { zeroed() };
        t.struct_size = size_of::<nvstx_api_v1_t>() as u32;
        t.build_info = Some(build_info);
        t.ctx_create = Some(ctx_create);
        t.ctx_destroy = Some(ctx_destroy);
        t.dev_enumerate = Some(dev_enumerate);
        t.dev_open = Some(dev_open);
        t.dev_capabilities = Some(dev_capabilities);
        t.dev_close = Some(dev_close);
        t
    }

    // S0.9 task 5: the engine half of the mock (open, region, submit, poll, fence, close), for the fail-stop policy
    // tests. Every accepted submit is recorded with its engine handle; poll answers it QUIESCED with MOCK_TASK_BYTES;
    // a STOP fence has no proof (FENCE_UNPROVEN), a DRAIN fence is proven.
    pub(crate) static NEXT_HANDLE: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(1);
    /// `(engine, task)` of every accepted submit, in order; poll takes an engine's out again.
    pub(crate) static SUBMITTED: std::sync::Mutex<Vec<(u64, u64)>> =
        std::sync::Mutex::new(Vec::new());
    /// Every engine that ever submitted (never drained): the "nothing was sent" oracle.
    pub(crate) static SENT_BY: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());
    /// The `bytes_out` the mock reports for every task.
    pub(crate) const MOCK_TASK_BYTES: u64 = 64;

    fn next(kind: u64) -> u64 {
        (kind << 56) | NEXT_HANDLE.fetch_add(1, Ordering::SeqCst)
    }
    unsafe extern "C" fn region_register(
        _dev: nvstx_handle_t,
        _a: *mut core::ffi::c_void,
        _l: u64,
        _acc: u32,
        _o: u64,
        out: *mut nvstx_handle_t,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        // SAFETY: ownership: caller's local handle; bounds: one handle; aliasing: unique; lifetime: this call.
        unsafe { (*out).raw = next(3) };
        0
    }
    unsafe extern "C" fn ok_handle(_h: nvstx_handle_t, _d: *mut nvstx_detail_t) -> nvstx_status_t {
        0
    }
    /// `dev_open` that leaves OPEN_DEVICES alone (the admission test asserts on it while these tests run).
    unsafe extern "C" fn dev_open_quiet(
        _c: nvstx_handle_t,
        _n: *const nvstx_name_t,
        _f: u64,
        out: *mut nvstx_handle_t,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        // SAFETY: ownership: caller's local handle; bounds: one handle; aliasing: unique; lifetime: this call.
        unsafe { (*out).raw = next(2) };
        0
    }
    unsafe extern "C" fn engine_open(
        _dev: nvstx_handle_t,
        _k: u32,
        _c: *const nvstx_engine_config_t,
        out: *mut nvstx_handle_t,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        // SAFETY: ownership: caller's local handle; bounds: one handle; aliasing: unique; lifetime: this call.
        unsafe { (*out).raw = next(4) };
        0
    }
    unsafe extern "C" fn submit(
        e: nvstx_handle_t,
        _op: *const nvstx_op_t,
        out: *mut nvstx_handle_t,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        let task = next(5);
        SUBMITTED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((e.raw, task));
        SENT_BY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(e.raw);
        // SAFETY: ownership: caller's local handle; bounds: one handle; aliasing: unique; lifetime: this call.
        unsafe { (*out).raw = task };
        0
    }
    unsafe extern "C" fn poll(
        e: nvstx_handle_t,
        out: *mut nvstx_completion_t,
        cap: u32,
        n_out: *mut u32,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        let mut s = SUBMITTED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut n = 0u32;
        // SAFETY: ownership: caller's vector of `cap` entries; bounds: at most `cap` written; aliasing: unique;
        // lifetime: this call.
        let o = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
        while n < cap {
            let Some(i) = s.iter().position(|&(eng, _)| eng == e.raw) else {
                break;
            };
            let (_, task) = s.remove(i);
            let c = &mut o[n as usize];
            c.task.raw = task;
            c.status = 0;
            c.flags = NVSTX_CF_QUIESCED;
            c.bytes_out = MOCK_TASK_BYTES;
            n += 1;
        }
        // SAFETY: ownership: caller's counter; bounds: one u32; aliasing: unique; lifetime: this call.
        unsafe { *n_out = n };
        0
    }
    unsafe extern "C" fn engine_fence(
        _e: nvstx_handle_t,
        mode: u32,
        r: *mut nvstx_fence_result_t,
        _d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        let stop = mode == 2;
        // SAFETY: ownership: caller's local result; bounds: one struct; aliasing: unique; lifetime: this call.
        unsafe { (*r).outcome = if stop { 2 } else { 1 } };
        if stop { -51 } else { 0 } // NVSTX_E_FENCE_UNPROVEN
    }

    /// `build_info` with fixed answers (ABI 1, NULL_BACKEND, pins byte 7), so the engine tests never see the
    /// admission test's temporary ABI_MAJOR or FLAGS changes.
    unsafe extern "C" fn build_info_fixed(
        out: *mut nvstx_build_info_t,
        d: *mut nvstx_detail_t,
    ) -> nvstx_status_t {
        // SAFETY: ownership: the caller's pointers, forwarded unchanged (as build_info); bounds: as build_info;
        // aliasing: as build_info; lifetime: this call.
        let st = unsafe { build_info(out, d) };
        // SAFETY: ownership: the caller's local (ffi::build_info); bounds: one struct; aliasing: unique &mut, the call
        // above has returned; lifetime: this call only.
        let o = unsafe { &mut *out };
        o.abi_major = 1;
        o.build_flags = 2;
        o.vendor_pins_digest = [7; 32];
        st
    }

    /// [`table`] plus the engine half: regions, engines, submit, poll and fences. Its build info, device open and
    /// close and context destroy touch none of the admission test's counters.
    pub(crate) fn table_engines() -> nvstx_api_v1_t {
        let mut t = table();
        t.build_info = Some(build_info_fixed);
        t.ctx_destroy = Some(ok_handle);
        t.dev_open = Some(dev_open_quiet);
        t.dev_close = Some(ok_handle);
        t.region_register = Some(region_register);
        t.region_deregister = Some(ok_handle);
        t.engine_open = Some(engine_open);
        t.engine_close = Some(ok_handle);
        t.submit = Some(submit);
        t.poll = Some(poll);
        t.engine_fence = Some(engine_fence);
        t
    }

    /// A table whose dev_close always reports BUSY (error-path test).
    pub(crate) fn table_busy_close() -> nvstx_api_v1_t {
        let mut t = table();
        t.dev_close = Some(busy);
        t
    }
}
