//! Allowlisted `unsafe` module `verbs` (schemas/workspace/unsafe-allowlist.toml; SEAM-01 INV-WS-05): the rdma-core
//! verbs this provider uses, reached only through `dlopen` of `libibverbs.so.1` and `libmlx5.so.1` at run time, so
//! nothing links verbs at build time (SEAM-01 INV-WS-60 R1) and x86 builds need no verbs headers. Every unsafe block
//! carries the four-clause `// SAFETY:` comment (INV-WS-04).
//!
//! The struct mirrors follow rdma-core 2607.0.8's public headers (`infiniband/verbs.h`, `infiniband/mlx5dv.h`; the
//! version native/nvidia-shim/vendor-pins.toml pins), field for field, with the platform's `pthread_*` types from
//! libc. A mirror is truncated only after the last field this module reads, and only for structs the library
//! allocates. Those layouts are rdma-core's stable public ABI (new members are appended).

use core::ffi::{c_char, c_int, c_uint, c_void};
use std::ffi::CStr;
use std::time::{Duration, Instant};

use nv_stx_transport::cuobject::{Descriptor, DirectError};

use crate::{Config, Engine, MAX_BOUNCE_SLOTS, OpenError};

// ---- opaque handles ----
#[repr(C)]
pub(crate) struct IbvDevice {
    _p: [u8; 0],
}
#[repr(C)]
pub(crate) struct IbvPd {
    _p: [u8; 0],
}
#[repr(C)]
pub(crate) struct IbvAh {
    _p: [u8; 0],
}
#[repr(C)]
pub(crate) struct IbvSrq {
    _p: [u8; 0],
}

type PollCq = unsafe extern "C" fn(*mut IbvCq, c_int, *mut IbvWc) -> c_int;

/// `struct ibv_context`, truncated after `ops.poll_cq`: `device`, then `ibv_context_ops`, whose first eleven members
/// (`_compat_query_device` .. `_compat_create_cq`) precede `poll_cq`.
#[repr(C)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
pub(crate) struct IbvContext {
    device: *mut IbvDevice,
    ops_before_poll_cq: [*mut c_void; 11],
    poll_cq: Option<PollCq>,
}

/// `struct ibv_cq`, truncated after `context`.
#[repr(C)]
pub(crate) struct IbvCq {
    context: *mut IbvContext,
}

/// `struct ibv_qp` (complete: `ibv_qp_ex` embeds it).
#[repr(C)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
pub(crate) struct IbvQp {
    context: *mut IbvContext,
    qp_context: *mut c_void,
    pd: *mut IbvPd,
    send_cq: *mut IbvCq,
    recv_cq: *mut IbvCq,
    srq: *mut IbvSrq,
    handle: u32,
    qp_num: u32,
    state: c_int,
    qp_type: c_int,
    mutex: libc::pthread_mutex_t,
    cond: libc::pthread_cond_t,
    events_completed: u32,
}

type WrStart = unsafe extern "C" fn(*mut IbvQpEx);
type WrComplete = unsafe extern "C" fn(*mut IbvQpEx) -> c_int;
type WrRdma = unsafe extern "C" fn(*mut IbvQpEx, u32, u64);
type WrSetSge = unsafe extern "C" fn(*mut IbvQpEx, u32, u64, u32);
type WrSetDcAddr = unsafe extern "C" fn(*mut Mlx5QpEx, *mut IbvAh, u32, u64);

/// `struct ibv_qp_ex`, truncated after `wr_abort`.
#[repr(C)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
pub(crate) struct IbvQpEx {
    qp_base: IbvQp,
    comp_mask: u64,
    wr_id: u64,
    wr_flags: c_uint,
    wr_atomic_cmp_swp: *mut c_void,
    wr_atomic_fetch_add: *mut c_void,
    wr_bind_mw: *mut c_void,
    wr_local_inv: *mut c_void,
    wr_rdma_read: Option<WrRdma>,
    wr_rdma_write: Option<WrRdma>,
    wr_rdma_write_imm: *mut c_void,
    wr_send: *mut c_void,
    wr_send_imm: *mut c_void,
    wr_send_inv: *mut c_void,
    wr_send_tso: *mut c_void,
    wr_set_ud_addr: *mut c_void,
    wr_set_xrc_srqn: *mut c_void,
    wr_set_inline_data: *mut c_void,
    wr_set_inline_data_list: *mut c_void,
    wr_set_sge: Option<WrSetSge>,
    wr_set_sge_list: *mut c_void,
    wr_start: Option<WrStart>,
    wr_complete: Option<WrComplete>,
    wr_abort: Option<WrStart>,
}

/// `struct mlx5dv_qp_ex`, truncated after `wr_set_dc_addr`.
#[repr(C)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
pub(crate) struct Mlx5QpEx {
    comp_mask: u64,
    wr_set_dc_addr: Option<WrSetDcAddr>,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IbvQpCap {
    max_send_wr: u32,
    max_recv_wr: u32,
    max_send_sge: u32,
    max_recv_sge: u32,
    max_inline_data: u32,
}

#[repr(C)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
struct IbvRxHashConf {
    rx_hash_function: u8,
    rx_hash_key_len: u8,
    rx_hash_key: *mut u8,
    rx_hash_fields_mask: u64,
}

#[repr(C)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
struct IbvQpInitAttrEx {
    qp_context: *mut c_void,
    send_cq: *mut IbvCq,
    recv_cq: *mut IbvCq,
    srq: *mut IbvSrq,
    cap: IbvQpCap,
    qp_type: c_int,
    sq_sig_all: c_int,
    comp_mask: u32,
    pd: *mut IbvPd,
    xrcd: *mut c_void,
    create_flags: u32,
    max_tso_header: u16,
    rwq_ind_tbl: *mut c_void,
    rx_hash_conf: IbvRxHashConf,
    source_qpn: u32,
    send_ops_flags: u64,
}

/// `struct mlx5dv_dc_init_attr`: the union of `dct_access_key` (u64) and `dci_streams` is 8-aligned after `dc_type`.
#[repr(C)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
struct Mlx5DcInitAttr {
    dc_type: c_int,
    dct_access_key: u64,
}

#[repr(C)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
struct Mlx5QpInitAttr {
    comp_mask: u64,
    create_flags: u32,
    dc_init_attr: Mlx5DcInitAttr,
    send_ops_flags: u64,
}

/// `union ibv_gid` (16 bytes, 8-aligned through its `__be64` view).
#[repr(C, align(8))]
#[derive(Clone, Copy, Default)]
pub(crate) struct IbvGid {
    raw: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
struct IbvGlobalRoute {
    dgid: IbvGid,
    flow_label: u32,
    sgid_index: u8,
    hop_limit: u8,
    traffic_class: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
struct IbvAhAttr {
    grh: IbvGlobalRoute,
    dlid: u16,
    sl: u8,
    src_path_bits: u8,
    static_rate: u8,
    is_global: u8,
    port_num: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
struct IbvQpAttr {
    qp_state: c_int,
    cur_qp_state: c_int,
    path_mtu: c_int,
    path_mig_state: c_int,
    qkey: u32,
    rq_psn: u32,
    sq_psn: u32,
    dest_qp_num: u32,
    qp_access_flags: c_uint,
    cap: IbvQpCap,
    ah_attr: IbvAhAttr,
    alt_ah_attr: IbvAhAttr,
    pkey_index: u16,
    alt_pkey_index: u16,
    en_sqd_async_notify: u8,
    sq_draining: u8,
    max_rd_atomic: u8,
    max_dest_rd_atomic: u8,
    min_rnr_timer: u8,
    port_num: u8,
    timeout: u8,
    retry_cnt: u8,
    rnr_retry: u8,
    alt_port_num: u8,
    alt_timeout: u8,
    rate_limit: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
pub(crate) struct IbvWc {
    wr_id: u64,
    status: c_int,
    opcode: c_int,
    vendor_err: u32,
    byte_len: u32,
    imm_data: u32,
    qp_num: u32,
    src_qp: u32,
    wc_flags: c_uint,
    pkey_index: u16,
    slid: u16,
    sl: u8,
    dlid_path_bits: u8,
}

/// `struct ibv_mr`.
#[repr(C)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
pub(crate) struct IbvMr {
    context: *mut IbvContext,
    pd: *mut IbvPd,
    addr: *mut c_void,
    length: usize,
    handle: u32,
    lkey: u32,
    rkey: u32,
}

#[cfg(feature = "client")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
struct IbvSrqAttr {
    max_wr: u32,
    max_sge: u32,
    srq_limit: u32,
}

#[cfg(feature = "client")]
#[repr(C)]
#[allow(dead_code)] // a layout mirror: every member is the header's, read or not
struct IbvSrqInitAttr {
    srq_context: *mut c_void,
    attr: IbvSrqAttr,
}

// ---- constants (rdma-core 2607.0.8 verbs.h, mlx5dv.h) ----
const IBV_QPT_DRIVER: c_int = 0xff;
const IBV_QP_INIT_ATTR_PD: u32 = 1 << 0;
const IBV_QP_INIT_ATTR_SEND_OPS_FLAGS: u32 = 1 << 6;
const IBV_QP_EX_WITH_RDMA_WRITE: u64 = 1 << 0;
const IBV_QP_EX_WITH_RDMA_READ: u64 = 1 << 4;
const MLX5DV_QP_INIT_ATTR_MASK_QP_CREATE_FLAGS: u64 = 1 << 0;
const MLX5DV_QP_INIT_ATTR_MASK_DC: u64 = 1 << 1;
const MLX5DV_QP_CREATE_DISABLE_SCATTER_TO_CQE: u32 = 1 << 3;
const MLX5DV_DCTYPE_DCI: c_int = 2;
const IBV_QP_STATE: c_int = 1 << 0;
#[cfg(feature = "client")]
const IBV_QP_ACCESS_FLAGS: c_int = 1 << 3;
const IBV_QP_PKEY_INDEX: c_int = 1 << 4;
const IBV_QP_PORT: c_int = 1 << 5;
const IBV_QP_AV: c_int = 1 << 7;
const IBV_QP_PATH_MTU: c_int = 1 << 8;
const IBV_QP_TIMEOUT: c_int = 1 << 9;
const IBV_QP_RETRY_CNT: c_int = 1 << 10;
const IBV_QP_RNR_RETRY: c_int = 1 << 11;
const IBV_QP_MAX_QP_RD_ATOMIC: c_int = 1 << 13;
#[cfg(feature = "client")]
const IBV_QP_MIN_RNR_TIMER: c_int = 1 << 15;
const IBV_QP_SQ_PSN: c_int = 1 << 16;
const IBV_QPS_RESET: c_int = 0;
const IBV_QPS_INIT: c_int = 1;
const IBV_QPS_RTR: c_int = 2;
const IBV_QPS_RTS: c_int = 3;
const IBV_QPS_ERR: c_int = 6;
const IBV_ACCESS_LOCAL_WRITE: c_int = 1;
const IBV_SEND_SIGNALED: c_uint = 1 << 1;
const IBV_WC_SUCCESS: c_int = 0;
#[cfg(feature = "client")]
const MLX5DV_DCTYPE_DCT: c_int = 1;
#[cfg(feature = "client")]
const IBV_ACCESS_REMOTE_WRITE: c_int = 1 << 1;
#[cfg(feature = "client")]
const IBV_ACCESS_REMOTE_READ: c_int = 1 << 2;

/// The most address handles one engine caches; past it the cache is emptied (a client chooses the GID, so the cache
/// is bounded).
const AH_CACHE_MAX: usize = 64;
/// How long a posted write may wait for its completion before the QP is moved to the error state; the QP's own
/// `timeout` × (`retry_cnt` + 1) is far shorter (about 2.1 s at 16 and 7).
const COMPLETION_DEADLINE: Duration = Duration::from_secs(30);
/// How long the flush completion may take after the QP moved to the error state.
const FLUSH_DEADLINE: Duration = Duration::from_secs(5);

// ---- the loaded library ----

/// The `dlerror()` text, or a fixed note when there is none.
fn dlerror_text() -> String {
    // SAFETY: ownership: dlerror returns a thread-local string libc owns; bounds: none; aliasing: read once here;
    // lifetime: copied before the next dl* call on this thread.
    let e = unsafe { libc::dlerror() };
    if e.is_null() {
        return "no dlerror text".to_owned();
    }
    // SAFETY: ownership: `e` is libc's NUL-terminated thread-local text, not freed by us; bounds: read up to its NUL;
    // aliasing: nothing writes it before the copy; lifetime: copied into a String at once.
    unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned()
}

fn dlopen(name: &CStr) -> Result<*mut c_void, OpenError> {
    // SAFETY: ownership: the handle is kept by `Fns` and never closed (the symbols stay valid for the process);
    // bounds: dlopen reads `name` up to its NUL; aliasing: none; lifetime: `name` is a static C string.
    let h = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if h.is_null() {
        return Err(OpenError::Library(dlerror_text()));
    }
    Ok(h)
}

fn dlsym(lib: *mut c_void, name: &CStr) -> Result<*mut c_void, OpenError> {
    // SAFETY: ownership: `lib` is a live dlopen handle never closed; bounds: dlsym reads `name` up to its NUL;
    // aliasing: none; lifetime: the returned address is valid while the library stays loaded (always).
    let p = unsafe { libc::dlsym(lib, name.as_ptr()) };
    if p.is_null() {
        return Err(OpenError::Library(format!(
            "symbol {} missing",
            name.to_string_lossy()
        )));
    }
    Ok(p)
}

/// Loads one symbol as the function-pointer type `T` the macro names.
macro_rules! load {
    ($lib:expr, $name:literal, $ty:ty) => {{
        let p = dlsym($lib, $name)?;
        // SAFETY: ownership: the address belongs to a library that is never unloaded; bounds: a function pointer
        // and a data pointer have the same size on the Linux targets this crate builds for; aliasing: the address
        // is copied, not borrowed; lifetime: valid for the process. `$ty` is the C prototype from rdma-core
        // 2607.0.8's headers for this exported symbol.
        unsafe { core::mem::transmute::<*mut c_void, $ty>(p) }
    }};
}

/// The exported verbs and mlx5dv entry points this crate calls.
#[derive(Clone, Copy)]
pub(crate) struct Fns {
    get_device_list: unsafe extern "C" fn(*mut c_int) -> *mut *mut IbvDevice,
    free_device_list: unsafe extern "C" fn(*mut *mut IbvDevice),
    get_device_name: unsafe extern "C" fn(*mut IbvDevice) -> *const c_char,
    open_device: unsafe extern "C" fn(*mut IbvDevice) -> *mut IbvContext,
    close_device: unsafe extern "C" fn(*mut IbvContext) -> c_int,
    alloc_pd: unsafe extern "C" fn(*mut IbvContext) -> *mut IbvPd,
    dealloc_pd: unsafe extern "C" fn(*mut IbvPd) -> c_int,
    reg_mr: unsafe extern "C" fn(*mut IbvPd, *mut c_void, usize, c_int) -> *mut IbvMr,
    dereg_mr: unsafe extern "C" fn(*mut IbvMr) -> c_int,
    create_cq:
        unsafe extern "C" fn(*mut IbvContext, c_int, *mut c_void, *mut c_void, c_int) -> *mut IbvCq,
    destroy_cq: unsafe extern "C" fn(*mut IbvCq) -> c_int,
    modify_qp: unsafe extern "C" fn(*mut IbvQp, *mut IbvQpAttr, c_int) -> c_int,
    destroy_qp: unsafe extern "C" fn(*mut IbvQp) -> c_int,
    qp_to_qp_ex: unsafe extern "C" fn(*mut IbvQp) -> *mut IbvQpEx,
    create_ah: unsafe extern "C" fn(*mut IbvPd, *mut IbvAhAttr) -> *mut IbvAh,
    destroy_ah: unsafe extern "C" fn(*mut IbvAh) -> c_int,
    mlx5dv_create_qp: unsafe extern "C" fn(
        *mut IbvContext,
        *mut IbvQpInitAttrEx,
        *mut Mlx5QpInitAttr,
    ) -> *mut IbvQp,
    mlx5dv_qp_ex_from_ibv_qp_ex: unsafe extern "C" fn(*mut IbvQpEx) -> *mut Mlx5QpEx,
    #[cfg(feature = "client")]
    query_gid: unsafe extern "C" fn(*mut IbvContext, u8, c_int, *mut IbvGid) -> c_int,
    #[cfg(feature = "client")]
    create_srq: unsafe extern "C" fn(*mut IbvPd, *mut IbvSrqInitAttr) -> *mut IbvSrq,
    #[cfg(feature = "client")]
    destroy_srq: unsafe extern "C" fn(*mut IbvSrq) -> c_int,
}

impl Fns {
    pub(crate) fn load() -> Result<Self, OpenError> {
        let ibv = dlopen(c"libibverbs.so.1")?;
        let mlx5 = dlopen(c"libmlx5.so.1")?;
        Ok(Self {
            get_device_list: load!(
                ibv,
                c"ibv_get_device_list",
                unsafe extern "C" fn(*mut c_int) -> *mut *mut IbvDevice
            ),
            free_device_list: load!(
                ibv,
                c"ibv_free_device_list",
                unsafe extern "C" fn(*mut *mut IbvDevice)
            ),
            get_device_name: load!(
                ibv,
                c"ibv_get_device_name",
                unsafe extern "C" fn(*mut IbvDevice) -> *const c_char
            ),
            open_device: load!(
                ibv,
                c"ibv_open_device",
                unsafe extern "C" fn(*mut IbvDevice) -> *mut IbvContext
            ),
            close_device: load!(
                ibv,
                c"ibv_close_device",
                unsafe extern "C" fn(*mut IbvContext) -> c_int
            ),
            alloc_pd: load!(
                ibv,
                c"ibv_alloc_pd",
                unsafe extern "C" fn(*mut IbvContext) -> *mut IbvPd
            ),
            dealloc_pd: load!(
                ibv,
                c"ibv_dealloc_pd",
                unsafe extern "C" fn(*mut IbvPd) -> c_int
            ),
            reg_mr: load!(
                ibv,
                c"ibv_reg_mr",
                unsafe extern "C" fn(*mut IbvPd, *mut c_void, usize, c_int) -> *mut IbvMr
            ),
            dereg_mr: load!(
                ibv,
                c"ibv_dereg_mr",
                unsafe extern "C" fn(*mut IbvMr) -> c_int
            ),
            create_cq: load!(
                ibv,
                c"ibv_create_cq",
                unsafe extern "C" fn(
                    *mut IbvContext,
                    c_int,
                    *mut c_void,
                    *mut c_void,
                    c_int,
                ) -> *mut IbvCq
            ),
            destroy_cq: load!(
                ibv,
                c"ibv_destroy_cq",
                unsafe extern "C" fn(*mut IbvCq) -> c_int
            ),
            modify_qp: load!(
                ibv,
                c"ibv_modify_qp",
                unsafe extern "C" fn(*mut IbvQp, *mut IbvQpAttr, c_int) -> c_int
            ),
            destroy_qp: load!(
                ibv,
                c"ibv_destroy_qp",
                unsafe extern "C" fn(*mut IbvQp) -> c_int
            ),
            qp_to_qp_ex: load!(
                ibv,
                c"ibv_qp_to_qp_ex",
                unsafe extern "C" fn(*mut IbvQp) -> *mut IbvQpEx
            ),
            create_ah: load!(
                ibv,
                c"ibv_create_ah",
                unsafe extern "C" fn(*mut IbvPd, *mut IbvAhAttr) -> *mut IbvAh
            ),
            destroy_ah: load!(
                ibv,
                c"ibv_destroy_ah",
                unsafe extern "C" fn(*mut IbvAh) -> c_int
            ),
            mlx5dv_create_qp: load!(
                mlx5,
                c"mlx5dv_create_qp",
                unsafe extern "C" fn(
                    *mut IbvContext,
                    *mut IbvQpInitAttrEx,
                    *mut Mlx5QpInitAttr,
                ) -> *mut IbvQp
            ),
            mlx5dv_qp_ex_from_ibv_qp_ex: load!(
                mlx5,
                c"mlx5dv_qp_ex_from_ibv_qp_ex",
                unsafe extern "C" fn(*mut IbvQpEx) -> *mut Mlx5QpEx
            ),
            #[cfg(feature = "client")]
            query_gid: load!(
                ibv,
                c"ibv_query_gid",
                unsafe extern "C" fn(*mut IbvContext, u8, c_int, *mut IbvGid) -> c_int
            ),
            #[cfg(feature = "client")]
            create_srq: load!(
                ibv,
                c"ibv_create_srq",
                unsafe extern "C" fn(*mut IbvPd, *mut IbvSrqInitAttr) -> *mut IbvSrq
            ),
            #[cfg(feature = "client")]
            destroy_srq: load!(
                ibv,
                c"ibv_destroy_srq",
                unsafe extern "C" fn(*mut IbvSrq) -> c_int
            ),
        })
    }
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Opens the device named `name` (`ibv_get_device_list`, then `ibv_open_device`).
fn open_named(f: &Fns, name: &str) -> Result<*mut IbvContext, OpenError> {
    let mut n: c_int = 0;
    // SAFETY: ownership: the list is freed below with ibv_free_device_list; bounds: `n` receives the count;
    // aliasing: `n` is a local borrowed only for the call; lifetime: the list lives until it is freed.
    let list = unsafe { (f.get_device_list)(&mut n) };
    if list.is_null() {
        return Err(OpenError::Device("ibv_get_device_list", errno()));
    }
    let mut ctx = core::ptr::null_mut();
    for i in 0..usize::try_from(n).unwrap_or(0) {
        // SAFETY: ownership: the list is libibverbs'; bounds: `i` < `n`, the list's length; aliasing: read only;
        // lifetime: the list is live until freed below.
        let slot = unsafe { list.add(i) };
        // SAFETY: ownership: as above, one element of the live list; bounds: `slot` is inside it; aliasing: read
        // only; lifetime: the list is live until freed below.
        let dev = unsafe { slot.read() };
        // SAFETY: ownership: `dev` is a live device of the list; bounds: none; aliasing: none; lifetime: the
        // returned name is the device's and lives while the list does.
        let cname = unsafe { (f.get_device_name)(dev) };
        if cname.is_null() {
            continue;
        }
        // SAFETY: ownership: the name is libibverbs'; bounds: NUL-terminated; aliasing: read only; lifetime: compared
        // before the list is freed.
        if unsafe { CStr::from_ptr(cname) }.to_bytes() == name.as_bytes() {
            // SAFETY: ownership: the context is closed by the engine's Drop; bounds: none; aliasing: none;
            // lifetime: an opened context outlives the device list (libibverbs keeps the device referenced).
            ctx = unsafe { (f.open_device)(dev) };
            break;
        }
    }
    // SAFETY: ownership: the list from ibv_get_device_list above, freed once; bounds: none; aliasing: no device
    // pointer of it is used after this; lifetime: ends here.
    unsafe { (f.free_device_list)(list) };
    if ctx.is_null() {
        return Err(OpenError::NoDevice(name.to_owned()));
    }
    Ok(ctx)
}

fn modify(f: &Fns, qp: *mut IbvQp, attr: &mut IbvQpAttr, mask: c_int) -> Result<(), i32> {
    // SAFETY: ownership: `qp` is the engine's live QP; bounds: `attr` is a complete ibv_qp_attr mirror; aliasing:
    // `attr` is borrowed only for the call; lifetime: both outlive it.
    let rc = unsafe { (f.modify_qp)(qp, attr, mask) };
    if rc == 0 { Ok(()) } else { Err(rc) }
}

fn local_ah(cfg: &Config) -> IbvAhAttr {
    IbvAhAttr {
        grh: IbvGlobalRoute {
            sgid_index: cfg.gid_index,
            hop_limit: cfg.hop_limit,
            ..IbvGlobalRoute::default()
        },
        is_global: 1,
        port_num: cfg.port,
        ..IbvAhAttr::default()
    }
}

/// An address handle's destination: the descriptor's GID (RoCE) and LID.
type AhKey = (Option<[u8; 16]>, u16);

/// The server half: one DCI QP, one CQ and one registered bounce buffer, used from the provider's worker thread only.
pub(crate) struct DciEngine {
    f: Fns,
    cfg: Config,
    ctx: *mut IbvContext,
    pd: *mut IbvPd,
    cq: *mut IbvCq,
    qp: *mut IbvQp,
    qpx: *mut IbvQpEx,
    mqpx: *mut Mlx5QpEx,
    mr: *mut IbvMr,
    lkey: u32,
    /// The bounce slots, one registration: slot `k` is `buf[k * slot_bytes..][..slot_bytes]`.
    buf: Vec<u8>,
    slot_bytes: usize,
    slots: usize,
    /// Writes posted through [`Engine::post_write`] and not yet reaped.
    posted: usize,
    /// The address handle each of those writes uses, by post id: an AH one of them names is never destroyed
    /// ([`evict`]).
    in_flight: Vec<(u64, *mut IbvAh)>,
    /// The last progress: a post that found nothing posted, or a completion; the completion deadline runs from it.
    progress: Instant,
    poll_cq: PollCq,
    ahs: Vec<(AhKey, *mut IbvAh)>,
    next_wr: u64,
    /// The QP and the bounce region are gone (a write's completion never came): every later write is `Unavailable`.
    dead: bool,
}

impl DciEngine {
    pub(crate) fn open(cfg: &Config) -> Result<Self, OpenError> {
        let slot_bytes = cfg.bounce_bytes.max(1);
        let slots = cfg.bounce_slots.clamp(1, MAX_BOUNCE_SLOTS);
        let f = Fns::load()?;
        let ctx = open_named(&f, &cfg.device)?;
        let mut e = Self {
            f,
            cfg: cfg.clone(),
            ctx,
            pd: core::ptr::null_mut(),
            cq: core::ptr::null_mut(),
            qp: core::ptr::null_mut(),
            qpx: core::ptr::null_mut(),
            mqpx: core::ptr::null_mut(),
            mr: core::ptr::null_mut(),
            lkey: 0,
            buf: vec![0u8; slot_bytes.saturating_mul(slots)],
            slot_bytes,
            slots,
            posted: 0,
            in_flight: Vec::new(),
            progress: Instant::now(),
            poll_cq: noop_poll,
            ahs: Vec::new(),
            next_wr: 1,
            dead: false,
        };
        e.build()?;
        Ok(e)
    }

    fn build(&mut self) -> Result<(), OpenError> {
        let f = self.f;
        // SAFETY: ownership: the PD is released in Drop; bounds: none; aliasing: none; lifetime: `ctx` is live.
        self.pd = unsafe { (f.alloc_pd)(self.ctx) };
        if self.pd.is_null() {
            return Err(OpenError::Device("ibv_alloc_pd", errno()));
        }
        // SAFETY: ownership: the CQ is destroyed in Drop; bounds: 64 entries, one outstanding write at a time;
        // aliasing: no channel or context pointer is passed; lifetime: `ctx` is live.
        self.cq = unsafe {
            (f.create_cq)(
                self.ctx,
                64,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
            )
        };
        if self.cq.is_null() {
            return Err(OpenError::Device("ibv_create_cq", errno()));
        }
        // SAFETY: ownership: the CQ is ours and live; bounds: reads its first member; aliasing: read only;
        // lifetime: the context outlives the CQ.
        let cq_ctx = unsafe { (*self.cq).context };
        // SAFETY: ownership: the context is ours and live; bounds: reads `ops.poll_cq` of the mirror; aliasing: read
        // only; lifetime: the provider's op table lives as long as the context.
        self.poll_cq = unsafe { (*cq_ctx).poll_cq }.ok_or(OpenError::Device("ops.poll_cq", 0))?;
        let mut attr = IbvQpInitAttrEx {
            qp_context: core::ptr::null_mut(),
            send_cq: self.cq,
            recv_cq: self.cq,
            srq: core::ptr::null_mut(),
            cap: IbvQpCap {
                max_send_wr: 64,
                max_send_sge: 1,
                ..IbvQpCap::default()
            },
            qp_type: IBV_QPT_DRIVER,
            sq_sig_all: 0,
            comp_mask: IBV_QP_INIT_ATTR_PD | IBV_QP_INIT_ATTR_SEND_OPS_FLAGS,
            pd: self.pd,
            xrcd: core::ptr::null_mut(),
            create_flags: 0,
            max_tso_header: 0,
            rwq_ind_tbl: core::ptr::null_mut(),
            rx_hash_conf: IbvRxHashConf {
                rx_hash_function: 0,
                rx_hash_key_len: 0,
                rx_hash_key: core::ptr::null_mut(),
                rx_hash_fields_mask: 0,
            },
            source_qpn: 0,
            send_ops_flags: IBV_QP_EX_WITH_RDMA_WRITE | IBV_QP_EX_WITH_RDMA_READ,
        };
        let mut dv = Mlx5QpInitAttr {
            comp_mask: MLX5DV_QP_INIT_ATTR_MASK_DC | MLX5DV_QP_INIT_ATTR_MASK_QP_CREATE_FLAGS,
            create_flags: MLX5DV_QP_CREATE_DISABLE_SCATTER_TO_CQE,
            dc_init_attr: Mlx5DcInitAttr {
                dc_type: MLX5DV_DCTYPE_DCI,
                dct_access_key: 0,
            },
            send_ops_flags: 0,
        };
        // SAFETY: ownership: the QP is destroyed in Drop; bounds: both attribute structs are complete mirrors;
        // aliasing: borrowed only for the call; lifetime: `ctx`, `pd` and `cq` are live.
        self.qp = unsafe { (f.mlx5dv_create_qp)(self.ctx, &mut attr, &mut dv) };
        if self.qp.is_null() {
            return Err(OpenError::Device("mlx5dv_create_qp (DCI)", errno()));
        }
        // SAFETY: ownership: the extended view of our QP, freed with it; bounds: none; aliasing: none; lifetime: the
        // QP's.
        self.qpx = unsafe { (f.qp_to_qp_ex)(self.qp) };
        if self.qpx.is_null() {
            return Err(OpenError::Device("ibv_qp_to_qp_ex", errno()));
        }
        // SAFETY: ownership: the mlx5 view of our QP, freed with it; bounds: none; aliasing: none; lifetime: the QP's.
        self.mqpx = unsafe { (f.mlx5dv_qp_ex_from_ibv_qp_ex)(self.qpx) };
        if self.mqpx.is_null() {
            return Err(OpenError::Device("mlx5dv_qp_ex_from_ibv_qp_ex", errno()));
        }
        // only checked here, never kept: the provider swaps them with the QP's state (see `post_dc`)
        // SAFETY: ownership: `qpx` and `mqpx` are our live QP's views; bounds: `ops` reads members of the two mirrors;
        // aliasing: read only; lifetime: the QP's.
        if unsafe { ops(self.qpx, self.mqpx) }.is_none() {
            return Err(OpenError::Device("ibv_qp_ex ops", 0));
        }
        self.bring_up()
            .map_err(|rc| OpenError::Device("ibv_modify_qp (DCI)", rc))?;
        // SAFETY: ownership: `buf` is never resized while registered (deregistered in Drop or quiesce first);
        // bounds: exactly `buf.len()` bytes; aliasing: the HCA reads it only while a write is posted, when nothing
        // else touches it; lifetime: the Vec outlives the registration.
        self.mr = unsafe {
            (f.reg_mr)(
                self.pd,
                self.buf.as_mut_ptr().cast(),
                self.buf.len(),
                IBV_ACCESS_LOCAL_WRITE,
            )
        };
        if self.mr.is_null() {
            return Err(OpenError::Device("ibv_reg_mr (bounce)", errno()));
        }
        // SAFETY: ownership: our live MR; bounds: reads `lkey`; aliasing: read only; lifetime: the MR's.
        self.lkey = unsafe { (*self.mr).lkey };
        tracing::info!(
            device = %self.cfg.device,
            port = self.cfg.port,
            gid_index = self.cfg.gid_index,
            bounce_bytes = self.slot_bytes,
            bounce_slots = self.slots,
            dc_key = format_args!("0x{:x}", self.cfg.dc_key),
            path_mtu = self.cfg.path_mtu,
            timeout = self.cfg.timeout,
            hop_limit = self.cfg.hop_limit,
            "cuobject-rdma: DCI ready"
        );
        Ok(())
    }

    /// RESET → INIT → RTR → RTS for a DCI (rdma-core `mlx5dv_create_qp(3)`; NVIDIA's DC example).
    fn bring_up(&mut self) -> Result<(), i32> {
        let mut a = IbvQpAttr {
            qp_state: IBV_QPS_INIT,
            port_num: self.cfg.port,
            ..IbvQpAttr::default()
        };
        modify(
            &self.f,
            self.qp,
            &mut a,
            IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT,
        )?;
        let mut a = IbvQpAttr {
            qp_state: IBV_QPS_RTR,
            path_mtu: self.cfg.path_mtu,
            ah_attr: local_ah(&self.cfg),
            ..IbvQpAttr::default()
        };
        modify(
            &self.f,
            self.qp,
            &mut a,
            IBV_QP_STATE | IBV_QP_PATH_MTU | IBV_QP_AV,
        )?;
        let mut a = IbvQpAttr {
            qp_state: IBV_QPS_RTS,
            timeout: self.cfg.timeout,
            retry_cnt: self.cfg.retry_cnt,
            rnr_retry: 7,
            max_rd_atomic: 1,
            ..IbvQpAttr::default()
        };
        modify(
            &self.f,
            self.qp,
            &mut a,
            IBV_QP_STATE
                | IBV_QP_TIMEOUT
                | IBV_QP_RETRY_CNT
                | IBV_QP_RNR_RETRY
                | IBV_QP_SQ_PSN
                | IBV_QP_MAX_QP_RD_ATOMIC,
        )
    }

    /// The address handle for the descriptor's GID (RoCE) or LID (InfiniBand), cached and bounded.
    fn ah_for(&mut self, d: &Descriptor) -> Result<*mut IbvAh, DirectError> {
        let key = (d.gid, d.lid);
        if let Some((_, ah)) = self.ahs.iter().find(|(k, _)| *k == key) {
            return Ok(*ah);
        }
        if self.ahs.len() >= AH_CACHE_MAX {
            let in_use: Vec<*mut IbvAh> = self.in_flight.iter().map(|(_, ah)| *ah).collect();
            for ah in evict(&mut self.ahs, &in_use) {
                // SAFETY: ownership: an AH this engine created, already removed from the cache; bounds: none;
                // aliasing: no posted write names it (`evict` keeps every AH in `in_flight`, the posts not yet
                // reaped, and a read runs only with nothing posted and is reaped before the next `ah_for`); lifetime:
                // ends here.
                unsafe { (self.f.destroy_ah)(ah) };
            }
        }
        let mut attr = local_ah(&self.cfg);
        attr.dlid = d.lid;
        match d.gid {
            Some(g) => attr.grh.dgid = IbvGid { raw: g },
            None => attr.is_global = 0,
        }
        // SAFETY: ownership: the AH is destroyed when evicted or in Drop; bounds: `attr` is a complete mirror;
        // aliasing: borrowed only for the call; lifetime: `pd` is live.
        let ah = unsafe { (self.f.create_ah)(self.pd, &mut attr) };
        if ah.is_null() {
            tracing::warn!(
                errno = errno(),
                "cuobject-rdma: ibv_create_ah refused the descriptor's address"
            );
            return Err(DirectError::Unavailable);
        }
        // the address handle's shape only, never the descriptor's GID, rkey or address
        tracing::info!(
            is_global = attr.is_global,
            sgid_index = attr.grh.sgid_index,
            hop_limit = attr.grh.hop_limit,
            port = attr.port_num,
            dlid = attr.dlid,
            "cuobject-rdma: address handle created"
        );
        self.ahs.push((key, ah));
        Ok(ah)
    }

    /// Posts one signalled RDMA_WRITE of the `len` bounce bytes at `local` to `remote` or, with `read`, one RDMA_READ
    /// of `len` bytes at `remote` into the bounce bytes at `local`.
    fn post(
        &mut self,
        d: &Descriptor,
        ah: *mut IbvAh,
        remote: u64,
        local: usize,
        len: u32,
        read: bool,
    ) -> Result<u64, DirectError> {
        if local
            .checked_add(len as usize)
            .is_none_or(|end| end > self.buf.len())
        {
            return Err(DirectError::OutOfRegion);
        }
        let id = self.next_wr;
        self.next_wr = self.next_wr.wrapping_add(1);
        let wr = DcWr {
            id,
            rkey: d.rkey,
            remote,
            ah,
            dctn: d.dctn,
            dc_key: self.cfg.dc_key,
            lkey: self.lkey,
            addr: self.buf.as_ptr() as u64 + local as u64,
            len,
            read,
        };
        // SAFETY: ownership: `qpx` and `mqpx` are our live QP's views, and the worker thread is the QP's only user;
        // bounds: the remote range was checked inside the client's region by the caller, and `local..local + len` lies
        // inside the registered bounce buffer (checked above); aliasing: those bounce bytes (one slot, or slot 0 for a
        // read run alone) are untouched until this post's completion is reaped; lifetime: the QP, the AH and the
        // registration all outlive the work request.
        let rc = match unsafe { post_dc(self.qpx, self.mqpx, &wr) } {
            Ok(()) => 0,
            Err(rc) => rc,
        };
        if rc != 0 {
            tracing::warn!(
                rc,
                errno = errno(),
                len,
                read,
                "cuobject-rdma: ibv_wr_complete refused the work request"
            );
            return Err(DirectError::Failed);
        }
        Ok(id)
    }

    fn poll_once(&mut self) -> Option<IbvWc> {
        let mut wc = IbvWc::default();
        // SAFETY: ownership: our live CQ; bounds: room for exactly one completion; aliasing: `wc` is a local
        // borrowed for the call; lifetime: both outlive it.
        let n = unsafe { (self.poll_cq)(self.cq, 1, &mut wc) };
        (n > 0).then_some(wc)
    }

    /// Waits for the completion of write `id`: the fence. Returns only once the HCA reported it (success or error),
    /// or once the QP and the bounce region are gone ([`Self::quiesce`]), so no byte of it can land afterwards.
    fn reap(&mut self, id: u64) -> Result<(), DirectError> {
        let started = Instant::now();
        let mut deadline = started + COMPLETION_DEADLINE;
        let mut flushing = false;
        let mut spins: u32 = 0;
        loop {
            if let Some(wc) = self.poll_once() {
                if wc.wr_id != id {
                    continue;
                }
                if wc.status == IBV_WC_SUCCESS && !flushing {
                    return Ok(());
                }
                tracing::warn!(
                    status = wc.status,
                    vendor_err = wc.vendor_err,
                    opcode = wc.opcode,
                    byte_len = wc.byte_len,
                    qp_num = wc.qp_num,
                    wc_flags = wc.wc_flags,
                    flushing,
                    elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                    "cuobject-rdma: the write completed in error"
                );
                self.recover();
                return Err(DirectError::Failed);
            }
            spins = spins.wrapping_add(1);
            if !spins.is_multiple_of(1024) {
                core::hint::spin_loop();
                continue;
            }
            std::thread::sleep(Duration::from_micros(5));
            if Instant::now() < deadline {
                continue;
            }
            if flushing {
                tracing::error!(
                    "cuobject-rdma: no flush completion; the QP and the bounce region are destroyed"
                );
                self.quiesce();
                return Err(DirectError::Failed);
            }
            tracing::warn!(
                "cuobject-rdma: no completion within the deadline; moving the QP to the error state"
            );
            let mut a = IbvQpAttr {
                qp_state: IBV_QPS_ERR,
                ..IbvQpAttr::default()
            };
            if modify(&self.f, self.qp, &mut a, IBV_QP_STATE).is_err() {
                self.quiesce();
                return Err(DirectError::Failed);
            }
            flushing = true;
            deadline = Instant::now() + FLUSH_DEADLINE;
        }
    }

    /// The fence after a failed write: moves the QP to the error state (`to_error`, or once the flush deadline passed)
    /// and reaps every posted write's completion, whatever its status; if they do not all come, destroys the QP and the
    /// bounce region ([`Self::quiesce`]). Then the DCI is reset and brought up again ([`Self::recover`]) unless it is
    /// dead. Nothing posted can land after this returns.
    fn drain(&mut self, to_error: bool) {
        let mut moved = to_error && self.move_to_error();
        if to_error && !moved {
            self.quiesce();
            self.posted = 0;
            self.in_flight.clear();
            return;
        }
        let mut deadline = Instant::now() + FLUSH_DEADLINE;
        while self.posted > 0 {
            if let Some(wc) = self.poll_once() {
                self.posted -= 1;
                self.in_flight.retain(|(id, _)| *id != wc.wr_id);
                continue;
            }
            std::thread::sleep(Duration::from_micros(5));
            if Instant::now() < deadline {
                continue;
            }
            if !moved && self.move_to_error() {
                moved = true;
                deadline = Instant::now() + FLUSH_DEADLINE;
                continue;
            }
            tracing::error!(
                outstanding = self.posted,
                "cuobject-rdma: no flush completion; the QP and the bounce region are destroyed"
            );
            self.quiesce();
            self.posted = 0;
            self.in_flight.clear();
            return;
        }
        self.in_flight.clear();
        self.recover();
    }

    /// Moves the QP to the error state, which flushes every posted work request; `false` if verbs refused.
    fn move_to_error(&mut self) -> bool {
        let mut a = IbvQpAttr {
            qp_state: IBV_QPS_ERR,
            ..IbvQpAttr::default()
        };
        modify(&self.f, self.qp, &mut a, IBV_QP_STATE).is_ok()
    }

    /// After a failed write: RESET, then the bring-up again (cuObject's `qp_reset_on_failure`); if that fails, the
    /// engine is quiesced.
    fn recover(&mut self) {
        let mut a = IbvQpAttr {
            qp_state: IBV_QPS_RESET,
            ..IbvQpAttr::default()
        };
        if modify(&self.f, self.qp, &mut a, IBV_QP_STATE).is_err() || self.bring_up().is_err() {
            tracing::error!("cuobject-rdma: the DCI did not come back after a failed write");
            self.quiesce();
        }
    }

    /// Destroys the QP and deregisters the bounce region, so nothing posted can still move a byte; the engine is
    /// then dead.
    fn quiesce(&mut self) {
        if !self.qp.is_null() {
            // SAFETY: ownership: our QP, destroyed once (nulled below); bounds: none; aliasing: the views `qpx` and
            // `mqpx` are nulled with it; lifetime: ends here.
            unsafe { (self.f.destroy_qp)(self.qp) };
            self.qp = core::ptr::null_mut();
            self.qpx = core::ptr::null_mut();
            self.mqpx = core::ptr::null_mut();
        }
        if !self.mr.is_null() {
            // SAFETY: ownership: our MR, deregistered once (nulled below); bounds: none; aliasing: no QP can use it
            // (destroyed above); lifetime: ends here.
            unsafe { (self.f.dereg_mr)(self.mr) };
            self.mr = core::ptr::null_mut();
        }
        self.dead = true;
    }
}

/// The address-handle cache at its bound: removes from `cache`, and returns, every handle no posted write names
/// (`in_use`); the handles in use stay cached (#2030 review M1: with several writes posted, destroying an AH one of
/// them names is a use after free in the HCA's view). `in_use` holds at most [`MAX_BOUNCE_SLOTS`] handles, below
/// `AH_CACHE_MAX`, so eviction always makes room.
const _: () = assert!(
    MAX_BOUNCE_SLOTS < AH_CACHE_MAX,
    "eviction always makes room"
);

fn evict<K, H: Copy + PartialEq>(cache: &mut Vec<(K, H)>, in_use: &[H]) -> Vec<H> {
    let mut gone = Vec::new();
    cache.retain(|(_, h)| {
        let keep = in_use.contains(h);
        if !keep {
            gone.push(*h);
        }
        keep
    });
    gone
}

impl Engine for DciEngine {
    fn slots(&self) -> usize {
        self.slots
    }

    fn slot_bytes(&self) -> usize {
        self.slot_bytes
    }

    fn post_write(
        &mut self,
        slot: usize,
        d: &Descriptor,
        offset: u64,
        bytes: &[u8],
    ) -> Result<u64, DirectError> {
        if self.dead {
            return Err(DirectError::Unavailable);
        }
        let len = u64::try_from(bytes.len()).map_err(|_| DirectError::OutOfRegion)?;
        if slot >= self.slots || bytes.len() > self.slot_bytes || !d.holds(offset, len) {
            return Err(DirectError::OutOfRegion);
        }
        let ah = self.ah_for(d)?;
        let local = slot * self.slot_bytes;
        self.buf[local..local + bytes.len()].copy_from_slice(bytes);
        // `holds` bounded offset + len by the u32 region size, and parse refused an address that overflows
        let remote = d.addr + offset;
        let n32 = u32::try_from(bytes.len()).map_err(|_| DirectError::OutOfRegion)?;
        let id = self.post(d, ah, remote, local, n32, false)?;
        if self.posted == 0 {
            self.progress = Instant::now();
        }
        self.posted += 1;
        self.in_flight.push((id, ah));
        Ok(id)
    }

    /// The next posted write's completion. On an error completion, or none within the deadline, every other posted
    /// write is drained first ([`Self::drain`]: its error or flush completion reaped, or the QP and the bounce region
    /// destroyed), so `Err` returns only once no posted write can land; the DCI is then reset and brought up again.
    fn reap_next(&mut self) -> Result<u64, DirectError> {
        let mut spins: u32 = 0;
        loop {
            if let Some(id) = self.try_reap()? {
                return Ok(id);
            }
            spins = spins.wrapping_add(1);
            if !spins.is_multiple_of(1024) {
                core::hint::spin_loop();
                continue;
            }
            std::thread::sleep(Duration::from_micros(5));
        }
    }

    /// One look at the CQ. The completion deadline runs from the last progress (the post that found nothing posted,
    /// or the last completion), so it holds across calls whichever of [`Engine::reap_next`] or this the serve loop
    /// uses.
    fn try_reap(&mut self) -> Result<Option<u64>, DirectError> {
        if self.posted == 0 {
            return Err(DirectError::Failed);
        }
        if let Some(wc) = self.poll_once() {
            self.progress = Instant::now();
            self.posted = self.posted.saturating_sub(1);
            self.in_flight.retain(|(id, _)| *id != wc.wr_id);
            if wc.status == IBV_WC_SUCCESS {
                return Ok(Some(wc.wr_id));
            }
            tracing::warn!(
                status = wc.status,
                vendor_err = wc.vendor_err,
                opcode = wc.opcode,
                byte_len = wc.byte_len,
                qp_num = wc.qp_num,
                outstanding = self.posted,
                "cuobject-rdma: a write completed in error; draining every posted write"
            );
            self.drain(false);
            return Err(DirectError::Failed);
        }
        if self.progress.elapsed() < COMPLETION_DEADLINE {
            return Ok(None);
        }
        tracing::warn!(
            outstanding = self.posted,
            "cuobject-rdma: no completion within the deadline; moving the QP to the error state"
        );
        self.drain(true);
        Err(DirectError::Failed)
    }

    /// RDMA R3: `len` bytes at `offset` of the client's region, read into the bounce buffer one bounce-sized RDMA_READ
    /// at a time (each reaped before the next, the fence) and copied out.
    fn read(&mut self, d: &Descriptor, offset: u64, len: u32) -> Result<Vec<u8>, DirectError> {
        if self.dead {
            return Err(DirectError::Unavailable);
        }
        if len == 0 || !d.holds(offset, u64::from(len)) {
            return Err(DirectError::OutOfRegion);
        }
        let ah = self.ah_for(d)?;
        debug_assert_eq!(self.posted, 0, "a read runs alone");
        let bounce = u32::try_from(self.slot_bytes).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(len as usize);
        let mut done: u32 = 0;
        while done < len {
            let n = (len - done).min(bounce);
            let remote = d.addr + offset + u64::from(done);
            let id = self.post(d, ah, remote, 0, n, true)?;
            self.reap(id)?;
            out.extend_from_slice(&self.buf[..n as usize]);
            done += n;
        }
        Ok(out)
    }
}

impl Drop for DciEngine {
    fn drop(&mut self) {
        for (_, ah) in self.ahs.drain(..) {
            // SAFETY: ownership: an AH this engine created; bounds: none; aliasing: no write is posted (Drop runs on
            // the worker between writes); lifetime: ends here.
            unsafe { (self.f.destroy_ah)(ah) };
        }
        self.quiesce();
        if !self.cq.is_null() {
            // SAFETY: ownership: our CQ, no QP left on it; bounds: none; aliasing: none; lifetime: ends here.
            unsafe { (self.f.destroy_cq)(self.cq) };
        }
        if !self.pd.is_null() {
            // SAFETY: ownership: our PD, every object on it released above; bounds: none; aliasing: none;
            // lifetime: ends here.
            unsafe { (self.f.dealloc_pd)(self.pd) };
        }
        // SAFETY: ownership: our context, every resource on it released above; bounds: none; aliasing: none;
        // lifetime: ends here.
        unsafe { (self.f.close_device)(self.ctx) };
    }
}

// Placeholders before the QP's ops are read (never called: `build` replaces every one or fails the open).
unsafe extern "C" fn noop_poll(_: *mut IbvCq, _: c_int, _: *mut IbvWc) -> c_int {
    0
}

/// One DC RDMA work request: what `post_dc` hands the provider.
struct DcWr {
    id: u64,
    rkey: u32,
    remote: u64,
    ah: *mut IbvAh,
    dctn: u32,
    dc_key: u64,
    lkey: u32,
    addr: u64,
    len: u32,
    /// An RDMA_READ of `len` bytes at `remote` into the local range, not an RDMA_WRITE from it.
    read: bool,
}

/// The work-request functions of one QP, read from its views now.
struct Ops {
    start: WrStart,
    complete: WrComplete,
    rdma_write: WrRdma,
    rdma_read: WrRdma,
    set_sge: WrSetSge,
    set_dc_addr: WrSetDcAddr,
}

/// Reads the QP's work-request functions; `None` when the provider left one out.
///
/// # Safety
/// `q` and `mq` point at the live views of one QP.
unsafe fn ops(q: *mut IbvQpEx, mq: *mut Mlx5QpEx) -> Option<Ops> {
    // SAFETY: ownership: the caller's live QP view; bounds: reads members of the mirror before `wr_abort`; aliasing:
    // read only; lifetime: the QP's (the function pointers are the provider's).
    let q = unsafe { &*q };
    // SAFETY: ownership: the caller's live mlx5 view of the same QP; bounds: reads `wr_set_dc_addr`; aliasing: read
    // only; lifetime: the QP's.
    let set_dc_addr = unsafe { (*mq).wr_set_dc_addr }?;
    Some(Ops {
        start: q.wr_start?,
        complete: q.wr_complete?,
        rdma_write: q.wr_rdma_write?,
        rdma_read: q.wr_rdma_read?,
        set_sge: q.wr_set_sge?,
        set_dc_addr,
    })
}

/// Posts one signalled DC RDMA_WRITE (or, with `wr.read`, RDMA_READ) on the QP, with its work-request functions read from the QP at this call and
/// never from a copy. mlx5 swaps `wr_complete` with the QP's state: outside RTS it is `mlx5_send_wr_complete_error`,
/// which always returns EINVAL, and the move to RTS installs the real one (rdma-core `providers/mlx5/verbs.c`
/// `set_qp_operational_state`). A copy taken when the QP was created, before RTS, therefore refused every post with
/// rc 22 and nothing on the wire (the R2 card run of 04:07Z, 7 November 2026). `recover` resets the QP, so the same
/// holds after it. Returns `wr_complete`'s code, or `ENOSYS` when the provider left a function out.
///
/// # Safety
/// `q` and `mq` are the live views of one QP whose only user is the caller; `wr.ah` and the registered local range
/// `wr.addr..wr.addr + wr.len` (key `wr.lkey`) outlive the work request, and the remote range lies in the client's
/// region.
unsafe fn post_dc(q: *mut IbvQpEx, mq: *mut Mlx5QpEx, wr: &DcWr) -> Result<(), c_int> {
    // SAFETY: ownership: the caller's live QP views; bounds: `ops` only reads; aliasing: the caller is the QP's only
    // user; lifetime: the QP's.
    let Some(f) = (unsafe { ops(q, mq) }) else {
        return Err(libc::ENOSYS);
    };
    // SAFETY: ownership: the caller's live QP; bounds: none; aliasing: its only user; lifetime: the QP's.
    unsafe { (f.start)(q) };
    // SAFETY: ownership: the QP's `wr_id` member, between wr_start and wr_complete; bounds: one u64 write; aliasing:
    // the only writer; lifetime: the QP's.
    unsafe { (*q).wr_id = wr.id };
    // SAFETY: ownership: the QP's `wr_flags` member, between wr_start and wr_complete; bounds: one u32 write;
    // aliasing: the only writer; lifetime: the QP's.
    unsafe { (*q).wr_flags = IBV_SEND_SIGNALED };
    let op = if wr.read { f.rdma_read } else { f.rdma_write };
    // SAFETY: ownership: the caller's live QP; bounds: the caller checked the remote range (a read lands in the local
    // range, `len` bytes); aliasing: none; lifetime: the QP's.
    unsafe { op(q, wr.rkey, wr.remote) };
    // SAFETY: ownership: the QP's mlx5 view and the caller's AH; bounds: none; aliasing: none; lifetime: both outlive
    // the work request.
    unsafe { (f.set_dc_addr)(mq, wr.ah, wr.dctn, wr.dc_key) };
    // SAFETY: ownership: the caller's registered range; bounds: `len` bytes of it; aliasing: untouched until the
    // completion is reaped; lifetime: the registration outlives the work request.
    unsafe { (f.set_sge)(q, wr.lkey, wr.addr, wr.len) };
    // SAFETY: ownership: the caller's live QP; bounds: none; aliasing: none; lifetime: the QP's.
    match unsafe { (f.complete)(q) } {
        0 => Ok(()),
        rc => Err(rc),
    }
}

// ---- the host test client's half (feature `client`; test tooling, no artifact enables it) ----

/// A DCT-backed registered region on the client host and its P-5 descriptor: what a cuObject client offers a server.
#[cfg(feature = "client")]
pub struct HostRegion {
    f: Fns,
    ctx: *mut IbvContext,
    pd: *mut IbvPd,
    cq: *mut IbvCq,
    srq: *mut IbvSrq,
    qp: *mut IbvQp,
    mr: *mut IbvMr,
    buf: *mut u8,
    layout: std::alloc::Layout,
    descriptor: String,
    diag: String,
}

#[cfg(feature = "client")]
impl HostRegion {
    /// Opens `device`, creates a DCT keyed `dc_key` and registers `size` bytes for remote write, filled with `fill`.
    pub fn open(
        device: &str,
        port: u8,
        gid_index: u8,
        size: u32,
        dc_key: u64,
        fill: u8,
    ) -> Result<Self, OpenError> {
        let f = Fns::load()?;
        let ctx = open_named(&f, device)?;
        let layout = std::alloc::Layout::from_size_align(size as usize, 4096)
            .map_err(|_| OpenError::Device("region layout", 0))?;
        if size == 0 {
            return Err(OpenError::Device("region size 0", 0));
        }
        // SAFETY: ownership: freed in Drop with the same layout; bounds: `size` > 0 bytes, 4096-aligned; aliasing:
        // a fresh allocation; lifetime: outlives the registration (deregistered first in Drop).
        let buf = unsafe { std::alloc::alloc(layout) };
        if buf.is_null() {
            return Err(OpenError::Device("region allocation", 0));
        }
        // SAFETY: ownership: the fresh allocation above; bounds: exactly `size` bytes; aliasing: no other reference
        // yet; lifetime: the allocation's.
        unsafe { core::ptr::write_bytes(buf, fill, size as usize) };
        let mut r = Self {
            f,
            ctx,
            pd: core::ptr::null_mut(),
            cq: core::ptr::null_mut(),
            srq: core::ptr::null_mut(),
            qp: core::ptr::null_mut(),
            mr: core::ptr::null_mut(),
            buf,
            layout,
            descriptor: String::new(),
            diag: String::new(),
        };
        r.build(port, gid_index, size, dc_key)?;
        Ok(r)
    }

    fn build(&mut self, port: u8, gid_index: u8, size: u32, dc_key: u64) -> Result<(), OpenError> {
        let f = self.f;
        // SAFETY: ownership: released in Drop; bounds: none; aliasing: none; lifetime: `ctx` is live.
        self.pd = unsafe { (f.alloc_pd)(self.ctx) };
        if self.pd.is_null() {
            return Err(OpenError::Device("ibv_alloc_pd", errno()));
        }
        // SAFETY: ownership: destroyed in Drop; bounds: 16 entries (a DCT completes nothing here); aliasing: none;
        // lifetime: `ctx` is live.
        self.cq = unsafe {
            (f.create_cq)(
                self.ctx,
                16,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
            )
        };
        if self.cq.is_null() {
            return Err(OpenError::Device("ibv_create_cq", errno()));
        }
        let mut sa = IbvSrqInitAttr {
            srq_context: core::ptr::null_mut(),
            attr: IbvSrqAttr {
                max_wr: 1,
                max_sge: 1,
                srq_limit: 0,
            },
        };
        // SAFETY: ownership: destroyed in Drop; bounds: a complete mirror; aliasing: borrowed for the call;
        // lifetime: `pd` is live.
        self.srq = unsafe { (f.create_srq)(self.pd, &mut sa) };
        if self.srq.is_null() {
            return Err(OpenError::Device("ibv_create_srq", errno()));
        }
        let mut attr = IbvQpInitAttrEx {
            qp_context: core::ptr::null_mut(),
            send_cq: self.cq,
            recv_cq: self.cq,
            srq: self.srq,
            cap: IbvQpCap::default(),
            qp_type: IBV_QPT_DRIVER,
            sq_sig_all: 0,
            comp_mask: IBV_QP_INIT_ATTR_PD,
            pd: self.pd,
            xrcd: core::ptr::null_mut(),
            create_flags: 0,
            max_tso_header: 0,
            rwq_ind_tbl: core::ptr::null_mut(),
            rx_hash_conf: IbvRxHashConf {
                rx_hash_function: 0,
                rx_hash_key_len: 0,
                rx_hash_key: core::ptr::null_mut(),
                rx_hash_fields_mask: 0,
            },
            source_qpn: 0,
            send_ops_flags: 0,
        };
        let mut dv = Mlx5QpInitAttr {
            comp_mask: MLX5DV_QP_INIT_ATTR_MASK_DC,
            create_flags: 0,
            dc_init_attr: Mlx5DcInitAttr {
                dc_type: MLX5DV_DCTYPE_DCT,
                dct_access_key: dc_key,
            },
            send_ops_flags: 0,
        };
        // SAFETY: ownership: destroyed in Drop; bounds: complete mirrors; aliasing: borrowed for the call; lifetime:
        // `ctx`, `pd`, `cq` and `srq` are live.
        self.qp = unsafe { (f.mlx5dv_create_qp)(self.ctx, &mut attr, &mut dv) };
        if self.qp.is_null() {
            return Err(OpenError::Device("mlx5dv_create_qp (DCT)", errno()));
        }
        let cfg = Config::new(String::new(), port, gid_index);
        let mut a = IbvQpAttr {
            qp_state: IBV_QPS_INIT,
            port_num: port,
            qp_access_flags: (IBV_ACCESS_LOCAL_WRITE
                | IBV_ACCESS_REMOTE_WRITE
                | IBV_ACCESS_REMOTE_READ) as c_uint,
            ..IbvQpAttr::default()
        };
        modify(
            &f,
            self.qp,
            &mut a,
            IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS,
        )
        .map_err(|rc| OpenError::Device("ibv_modify_qp (DCT INIT)", rc))?;
        let mut a = IbvQpAttr {
            qp_state: IBV_QPS_RTR,
            path_mtu: cfg.path_mtu,
            min_rnr_timer: 12,
            ah_attr: local_ah(&cfg),
            ..IbvQpAttr::default()
        };
        modify(
            &f,
            self.qp,
            &mut a,
            IBV_QP_STATE | IBV_QP_MIN_RNR_TIMER | IBV_QP_AV | IBV_QP_PATH_MTU,
        )
        .map_err(|rc| OpenError::Device("ibv_modify_qp (DCT RTR)", rc))?;
        // SAFETY: ownership: deregistered in Drop before the allocation is freed; bounds: exactly `size` bytes of
        // our allocation; aliasing: the remote HCA writes it, and this process reads it only through `snapshot`;
        // lifetime: the allocation outlives the registration.
        self.mr = unsafe {
            (f.reg_mr)(
                self.pd,
                self.buf.cast(),
                size as usize,
                IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ,
            )
        };
        if self.mr.is_null() {
            return Err(OpenError::Device("ibv_reg_mr (region)", errno()));
        }
        // SAFETY: ownership: our live MR; bounds: reads `rkey`; aliasing: read only; lifetime: the MR's.
        let rkey = unsafe { (*self.mr).rkey };
        let mut gid = IbvGid::default();
        // SAFETY: ownership: `gid` is a local the call fills; bounds: one 16-byte GID; aliasing: borrowed for the
        // call; lifetime: `ctx` is live.
        let rc = unsafe { (f.query_gid)(self.ctx, port, c_int::from(gid_index), &mut gid) };
        if rc != 0 {
            return Err(OpenError::Device("ibv_query_gid", rc));
        }
        // SAFETY: ownership: our live DCT; bounds: reads `qp_num`; aliasing: read only; lifetime: the QP's.
        let dctn = unsafe { (*self.qp).qp_num };
        // SAFETY: ownership: our live DCT; bounds: reads `state` (libibverbs records it on each modify); aliasing:
        // read only; lifetime: the QP's.
        let state = unsafe { (*self.qp).state };
        let access = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ;
        self.diag = format!(
            "mr_access=0x{access:x} dct_access=0x{access:x} dctn=0x{:06x} dc_key=0x{dc_key:x} dct_state={state} port={port} gid_index={gid_index}",
            dctn & 0x00ff_ffff
        );
        let gid_hex: String = gid.raw.iter().map(|b| format!("{b:02x}")).collect();
        self.descriptor = format!(
            "{:016x}:{:08x}:{:08x}:{:04x}:{:06x}:1:{gid_hex}",
            self.buf as u64,
            size,
            rkey,
            0u16,
            dctn & 0x00ff_ffff
        );
        Ok(())
    }

    /// What the client advertised beside the descriptor, for the run record: the MR and DCT access flags, the DCT
    /// number and key, the DCT's state (2 = RTR), port and GID index. Never the rkey or the address.
    pub fn diag(&self) -> &str {
        &self.diag
    }

    /// The region's P-5 descriptor (81 characters): the `x-amz-rdma-token` a cuObject client sends.
    pub fn descriptor(&self) -> &str {
        &self.descriptor
    }

    /// Writes every byte of the region as `byte(offset)`: the source a PUT-by-RDMA_READ server reads (R3). Called before
    /// the descriptor is handed out, or between requests, so no server is reading the region (`&mut self`).
    pub fn fill(&mut self, byte: impl Fn(u64) -> u8) {
        let n = self.layout.size();
        self.write_with(n, |bytes| {
            for (i, b) in (0u64..).zip(bytes.iter_mut()) {
                *b = byte(i);
            }
        });
    }

    /// A copy of the region's bytes, read after the server reported its writes complete.
    pub fn snapshot(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.read_with(self.layout.size(), |b| out.extend_from_slice(b));
        out
    }

    /// Calls `f` with the region's first `n` bytes; `false` (and no call) when the region is shorter. For a client
    /// between requests: a server's RDMA_WRITE into the region completed before the server answered (the cuObject
    /// protocol), so nothing writes the bytes while `f` reads them.
    pub fn read_with(&self, n: usize, f: impl FnOnce(&[u8])) -> bool {
        if n > self.layout.size() {
            return false;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        // SAFETY: ownership: our allocation, borrowed shared through `&self`; bounds: `n` ≤ its size, checked above;
        // aliasing: no server transfer is in flight between requests (the protocol), and the only writer
        // (`write_with`) needs `&mut self`; lifetime: the borrow ends with this call.
        f(unsafe { core::slice::from_raw_parts(self.buf, n) });
        true
    }

    /// Calls `f` with the region's first `n` bytes to write; `false` (and no call) when the region is shorter. Only
    /// while no request naming the region is in flight (`&mut self`; a server reads it only during a request).
    pub fn write_with(&mut self, n: usize, f: impl FnOnce(&mut [u8])) -> bool {
        if n > self.layout.size() {
            return false;
        }
        // SAFETY: ownership: our allocation, borrowed mutably through `&mut self`; bounds: `n` ≤ its size, checked
        // above; aliasing: no other reference exists and no server reads the region between requests; lifetime: the
        // borrow ends with this call.
        f(unsafe { core::slice::from_raw_parts_mut(self.buf, n) });
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        true
    }
}

#[cfg(feature = "client")]
// SAFETY: ownership: a HostRegion owns its verbs objects and its allocation outright, and they move with it;
// bounds: none; aliasing: nothing is shared with another HostRegion, and libibverbs objects may be used from any
// thread (rdma-core's verbs are thread-safe), one thread at a time here since HostRegion is not Sync; lifetime: Drop
// releases them on whichever thread holds the value last.
unsafe impl Send for HostRegion {}

#[cfg(feature = "client")]
impl Drop for HostRegion {
    fn drop(&mut self) {
        if !self.mr.is_null() {
            // SAFETY: ownership: our MR, deregistered once; bounds: none; aliasing: none; lifetime: ends here.
            unsafe { (self.f.dereg_mr)(self.mr) };
        }
        if !self.qp.is_null() {
            // SAFETY: ownership: our DCT; bounds: none; aliasing: none; lifetime: ends here.
            unsafe { (self.f.destroy_qp)(self.qp) };
        }
        if !self.srq.is_null() {
            // SAFETY: ownership: our SRQ, its QP destroyed above; bounds: none; aliasing: none; lifetime: ends here.
            unsafe { (self.f.destroy_srq)(self.srq) };
        }
        if !self.cq.is_null() {
            // SAFETY: ownership: our CQ, its QP destroyed above; bounds: none; aliasing: none; lifetime: ends here.
            unsafe { (self.f.destroy_cq)(self.cq) };
        }
        if !self.pd.is_null() {
            // SAFETY: ownership: our PD, everything on it released above; bounds: none; aliasing: none; lifetime:
            // ends here.
            unsafe { (self.f.dealloc_pd)(self.pd) };
        }
        // SAFETY: ownership: our context; bounds: none; aliasing: none; lifetime: ends here.
        unsafe { (self.f.close_device)(self.ctx) };
        // SAFETY: ownership: the allocation from `open`, deregistered above; bounds: the same layout; aliasing: no
        // reference remains; lifetime: ends here.
        unsafe { std::alloc::dealloc(self.buf, self.layout) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mirrors' sizes on 64-bit Linux, from rdma-core 2607.0.8's headers (computed by hand from the declarations
    /// the module cites; pthread sizes from libc).
    #[test]
    fn the_mirrors_have_the_header_layouts() {
        assert_eq!(core::mem::size_of::<IbvGid>(), 16);
        assert_eq!(core::mem::align_of::<IbvGid>(), 8);
        assert_eq!(core::mem::size_of::<IbvGlobalRoute>(), 24);
        assert_eq!(core::mem::size_of::<IbvAhAttr>(), 32);
        assert_eq!(core::mem::size_of::<IbvQpCap>(), 20);
        assert_eq!(core::mem::size_of::<IbvQpAttr>(), 144);
        assert_eq!(core::mem::size_of::<IbvWc>(), 48);
        assert_eq!(core::mem::size_of::<Mlx5DcInitAttr>(), 16);
        assert_eq!(core::mem::size_of::<Mlx5QpInitAttr>(), 40);
        assert_eq!(core::mem::offset_of!(IbvContext, poll_cq), 8 + 11 * 8);
        assert_eq!(core::mem::offset_of!(IbvQpInitAttrEx, cap), 32);
        assert_eq!(core::mem::offset_of!(IbvQpInitAttrEx, pd), 64);
        assert_eq!(core::mem::offset_of!(IbvQpInitAttrEx, send_ops_flags), 128);
        assert_eq!(core::mem::size_of::<IbvQpInitAttrEx>(), 136);
        let qp = 48
            + 16
            + core::mem::size_of::<libc::pthread_mutex_t>()
            + core::mem::size_of::<libc::pthread_cond_t>();
        assert_eq!(core::mem::offset_of!(IbvQp, events_completed), qp);
        let base = core::mem::size_of::<IbvQp>();
        assert_eq!(core::mem::offset_of!(IbvQpEx, wr_id), base + 8);
        assert_eq!(
            core::mem::offset_of!(IbvQpEx, wr_rdma_write),
            base + 24 + 5 * 8
        );
        assert_eq!(core::mem::offset_of!(IbvQpEx, wr_start), base + 24 + 17 * 8);
        assert_eq!(core::mem::offset_of!(Mlx5QpEx, wr_set_dc_addr), 8);
        assert_eq!(core::mem::offset_of!(IbvMr, lkey), 36);
    }

    /// What the fake provider saw: the calls in order.
    static SEEN: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());

    unsafe extern "C" fn fake_start(_: *mut IbvQpEx) {
        SEEN.lock().unwrap().push("start");
    }
    unsafe extern "C" fn fake_write(_: *mut IbvQpEx, _: u32, _: u64) {
        SEEN.lock().unwrap().push("rdma_write");
    }
    unsafe extern "C" fn fake_read(_: *mut IbvQpEx, _: u32, _: u64) {
        SEEN.lock().unwrap().push("rdma_read");
    }
    unsafe extern "C" fn fake_dc(_: *mut Mlx5QpEx, _: *mut IbvAh, _: u32, _: u64) {
        SEEN.lock().unwrap().push("dc_addr");
    }
    unsafe extern "C" fn fake_sge(_: *mut IbvQpEx, _: u32, _: u64, _: u32) {
        SEEN.lock().unwrap().push("sge");
    }
    /// mlx5's `mlx5_send_wr_complete_error`: the QP is not in RTS.
    unsafe extern "C" fn fake_complete_error(_: *mut IbvQpEx) -> c_int {
        SEEN.lock().unwrap().push("complete_error");
        libc::EINVAL
    }
    unsafe extern "C" fn fake_complete(_: *mut IbvQpEx) -> c_int {
        SEEN.lock().unwrap().push("complete");
        0
    }

    /// The R2 card run of 04:07Z: the engine copied `wr_complete` while the QP was still in RESET, so every post met
    /// mlx5's error variant (rc 22) even after RTS. The provider swaps the pointer on the move to RTS (and back on a
    /// reset); `post_dc` must read it at each post.
    /// - DENY: before RTS, the error variant refuses the post with EINVAL.
    /// - PRESERVE: once the QP's `wr_complete` is the real one, the next post goes through it, in the order
    ///   start, rdma_write, dc_addr, sge, complete, with `wr_id` and the signalled flag set.
    #[test]
    fn a_post_reads_wr_complete_from_the_qp_at_each_call() {
        // SAFETY: ownership: a local, test-owned mirror; bounds: every member of both mirrors is an integer, a raw
        // pointer, an Option of a function pointer or a pthread type, all valid when zeroed; aliasing: only this test
        // touches it; lifetime: the test's.
        let mut q: IbvQpEx = unsafe { core::mem::zeroed() };
        let mut mq = Mlx5QpEx {
            comp_mask: 0,
            wr_set_dc_addr: Some(fake_dc),
        };
        q.wr_start = Some(fake_start);
        q.wr_rdma_write = Some(fake_write);
        q.wr_rdma_read = Some(fake_read);
        q.wr_set_sge = Some(fake_sge);
        q.wr_complete = Some(fake_complete_error);
        let wr = DcWr {
            id: 7,
            rkey: 1,
            remote: 0,
            ah: core::ptr::null_mut(),
            dctn: 0x12a,
            dc_key: 0xffee_ddcc,
            lkey: 2,
            addr: 0,
            len: 4096,
            read: false,
        };
        // SAFETY: ownership: the test's mirrors; bounds: the fakes touch nothing; aliasing: the only user; lifetime:
        // the test's.
        let before = unsafe { post_dc(&mut q, &mut mq, &wr) };
        assert_eq!(
            before,
            Err(libc::EINVAL),
            "outside RTS mlx5 refuses the post"
        );
        // the move to RTS: the provider installs the real wr_complete in the QP
        q.wr_complete = Some(fake_complete);
        SEEN.lock().unwrap().clear();
        // SAFETY: ownership: the test's mirrors; bounds: the fakes touch nothing; aliasing: the only user; lifetime:
        // the test's.
        let after = unsafe { post_dc(&mut q, &mut mq, &wr) };
        assert_eq!(
            after,
            Ok(()),
            "the post after RTS goes through the real wr_complete"
        );
        assert_eq!(
            *SEEN.lock().unwrap(),
            ["start", "rdma_write", "dc_addr", "sge", "complete"]
        );
        assert_eq!((q.wr_id, q.wr_flags), (7, IBV_SEND_SIGNALED));
        SEEN.lock().unwrap().clear();
        let rd = DcWr { read: true, ..wr };
        // SAFETY: ownership: the test's mirrors; bounds: the fakes touch nothing; aliasing: the only user; lifetime:
        // the test's.
        assert_eq!(unsafe { post_dc(&mut q, &mut mq, &rd) }, Ok(()));
        assert_eq!(
            SEEN.lock().unwrap()[1],
            "rdma_read",
            "R3's read takes the read op"
        );
        q.wr_set_sge = None;
        // SAFETY: ownership: the test's mirrors; bounds: the fakes touch nothing; aliasing: the only user; lifetime:
        // the test's.
        let missing = unsafe { post_dc(&mut q, &mut mq, &rd) };
        assert_eq!(
            missing,
            Err(libc::ENOSYS),
            "a provider without a function never posts"
        );
    }

    /// #2030 review M1: at the cache bound, only the address handles no posted write names are destroyed; the ones
    /// in flight stay cached, and with nothing posted every handle goes.
    #[test]
    fn eviction_never_destroys_an_address_handle_a_posted_write_names() {
        let mut cache: Vec<(u16, u32)> = (0..64u16).map(|k| (k, u32::from(k) + 100)).collect();
        let mut gone = evict(&mut cache, &[103, 107]);
        gone.sort_unstable();
        assert_eq!(gone.len(), 62, "every handle not in flight is destroyed");
        assert!(
            !gone.contains(&103) && !gone.contains(&107),
            "DENY: a handle in flight is never destroyed"
        );
        assert_eq!(
            cache,
            vec![(3, 103), (7, 107)],
            "the handles in flight stay cached"
        );
        let mut idle: Vec<(u16, u32)> = (0..64u16).map(|k| (k, u32::from(k))).collect();
        assert_eq!(
            evict(&mut idle, &[]).len(),
            64,
            "PRESERVE: with nothing posted, the whole cache is freed"
        );
        assert!(idle.is_empty());
    }
}
