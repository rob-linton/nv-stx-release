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
        .map(|c| *c as u8)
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

/// A pure-Rust mock function table (SEAM-10 §3.19 Miri row; plan R5): runs in `cargo test --workspace` without the
/// CMake-built shim. Behaviour is set per test through the atomics below. Unit tests only.
#[cfg(test)]
pub(crate) mod mock {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use nv_stx_nvidia_sys::bindings_v1::{nvstx_counter_t, nvstx_detail_t, nvstx_status_t};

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
        o.seam_version[0] = b'0' as core::ffi::c_char;
        o.seam_version[1] = b'.' as core::ffi::c_char;
        o.seam_version[2] = b'1' as core::ffi::c_char;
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

    /// A table whose dev_close always reports BUSY (error-path test).
    pub(crate) fn table_busy_close() -> nvstx_api_v1_t {
        let mut t = table();
        t.dev_close = Some(busy);
        t
    }
}
