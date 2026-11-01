//! The only `unsafe` module of `nv-stx-fabric` (SEAM-01 INV-WS-05; `unsafe-allowlist.toml`): calls through the
//! fabric shim's v0 table. Rust passes no callback, and every shim entry is `noexcept` (INV-FFI-01, -02, -03).

use nv_stx_fabric_sys::bindings_v0::{
    nvstx_fabric_api_v0_t, nvstx_fabric_build_info_t, nvstx_fabric_report_t, nvstx_fabric_status_t,
};

/// A failed table call: a missing member or a non-zero status.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum CallError {
    MissingMember,
    Status(nvstx_fabric_status_t),
}

pub(crate) fn build_info(
    t: &nvstx_fabric_api_v0_t,
) -> Result<nvstx_fabric_build_info_t, CallError> {
    let f = t.build_info.ok_or(CallError::MissingMember)?;
    let mut out = nvstx_fabric_build_info_t::sized();
    // SAFETY: ownership: `out` is a local the shim fills; bounds: struct_size tells the shim the buffer is exactly
    // sizeof(nvstx_fabric_build_info_t), and the shim writes no more (SEAM-10 §3.24); aliasing: the only reference
    // is the &mut passed here; lifetime: `out` outlives the call. `f` is a no-throw shim entry (INV-FFI-01).
    let st = unsafe { f(&mut out) };
    if st != 0 {
        return Err(CallError::Status(st));
    }
    Ok(out)
}

pub(crate) fn probe(t: &nvstx_fabric_api_v0_t) -> Result<nvstx_fabric_report_t, CallError> {
    let f = t.probe.ok_or(CallError::MissingMember)?;
    let mut out = nvstx_fabric_report_t::sized();
    // SAFETY: ownership: `out` is a local the shim fills; bounds: struct_size tells the shim the buffer is exactly
    // sizeof(nvstx_fabric_report_t), and the shim writes no more (SEAM-10 §3.24); aliasing: the only reference is
    // the &mut passed here; lifetime: `out` outlives the call. `f` is a no-throw shim entry (INV-FFI-01).
    let st = unsafe { f(&mut out) };
    if st != 0 {
        return Err(CallError::Status(st));
    }
    Ok(out)
}

/// Pure-Rust mock tables for the unit tests (SEAM-10 §3.19 Miri-row pattern). They live here because they are
/// `unsafe extern "C"` functions, and this is the crate's only `unsafe` module.
#[cfg(test)]
pub(crate) mod mock {
    use nv_stx_fabric_sys::FabricHandle;
    use nv_stx_fabric_sys::bindings_v0::{
        NVSTX_FABRIC_BUILD_NULL_BACKEND, NVSTX_FABRIC_E_INTERNAL_EXCEPTION, nvstx_fabric_api_v0_t,
        nvstx_fabric_build_info_t, nvstx_fabric_report_t, nvstx_fabric_status_t,
    };

    pub(crate) type Bi =
        unsafe extern "C" fn(*mut nvstx_fabric_build_info_t) -> nvstx_fabric_status_t;
    pub(crate) type Pr = unsafe extern "C" fn(*mut nvstx_fabric_report_t) -> nvstx_fabric_status_t;

    fn put(dst: &mut [u8], s: &[u8]) {
        dst[..s.len()].copy_from_slice(s);
    }

    fn write_bi(out: *mut nvstx_fabric_build_info_t, b: nvstx_fabric_build_info_t) {
        // SAFETY: ownership: `out` is the caller's sized local (ffi::build_info); bounds: one struct write of exactly
        // its size; aliasing: the caller holds no other reference during the call; lifetime: the local outlives it.
        unsafe { out.write(b) };
    }

    fn write_pr(out: *mut nvstx_fabric_report_t, r: nvstx_fabric_report_t) {
        // SAFETY: ownership: `out` is the caller's sized local (ffi::probe); bounds: one struct write of exactly its
        // size; aliasing: the caller holds no other reference during the call; lifetime: the local outlives it.
        unsafe { out.write(r) };
    }

    /// A null-backend build info, as the real null shim writes it.
    pub(crate) unsafe extern "C" fn bi_null(
        out: *mut nvstx_fabric_build_info_t,
    ) -> nvstx_fabric_status_t {
        let mut b = nvstx_fabric_build_info_t::sized();
        b.build_flags = NVSTX_FABRIC_BUILD_NULL_BACKEND;
        put(&mut b.backend, b"null");
        put(&mut b.seam_version, b"0.5");
        write_bi(out, b);
        0
    }
    /// A build without the null-backend bit.
    pub(crate) unsafe extern "C" fn bi_real(
        out: *mut nvstx_fabric_build_info_t,
    ) -> nvstx_fabric_status_t {
        let mut b = nvstx_fabric_build_info_t::sized();
        put(&mut b.backend, b"mock");
        put(&mut b.seam_version, b"0.5");
        write_bi(out, b);
        0
    }
    /// What the guard returns after catching an exception.
    pub(crate) unsafe extern "C" fn bi_throws(
        _: *mut nvstx_fabric_build_info_t,
    ) -> nvstx_fabric_status_t {
        NVSTX_FABRIC_E_INTERNAL_EXCEPTION
    }
    /// A backend name with no NUL.
    pub(crate) unsafe extern "C" fn bi_unterminated(
        out: *mut nvstx_fabric_build_info_t,
    ) -> nvstx_fabric_status_t {
        let mut b = nvstx_fabric_build_info_t::sized();
        b.backend = [b'x'; 16];
        write_bi(out, b);
        0
    }
    /// The null backend's report.
    pub(crate) unsafe extern "C" fn pr_null(
        out: *mut nvstx_fabric_report_t,
    ) -> nvstx_fabric_status_t {
        let mut r = nvstx_fabric_report_t::sized();
        r.write_emulated = 2;
        r.read_emulated = 2;
        write_pr(out, r);
        0
    }
    /// An emulation byte outside 0-2.
    pub(crate) unsafe extern "C" fn pr_bad(
        out: *mut nvstx_fabric_report_t,
    ) -> nvstx_fabric_status_t {
        let mut r = nvstx_fabric_report_t::sized();
        r.write_emulated = 7;
        write_pr(out, r);
        0
    }
    /// A status no header lists.
    pub(crate) unsafe extern "C" fn pr_status(
        _: *mut nvstx_fabric_report_t,
    ) -> nvstx_fabric_status_t {
        99
    }

    /// A handle around a mock v0.1 table.
    pub(crate) fn table(bi: Option<Bi>, pr: Option<Pr>) -> FabricHandle {
        FabricHandle::from_table(nvstx_fabric_api_v0_t {
            struct_size: 32,
            abi_major: 0,
            abi_minor: 1,
            reserved0: 0,
            build_info: bi,
            probe: pr,
        })
    }
}
