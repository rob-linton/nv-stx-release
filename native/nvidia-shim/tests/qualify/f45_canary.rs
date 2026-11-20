// F45 canary: does Rust's stack-overflow handler still fire after UCX initialisation? (WP-M0-09 task 4, plan A;
// M0 feasibility §11 F45; SEAM-10 §3.13 vendor pins.)
//
// A standalone Rust program (no crate, no dependency: built with plain `rustc` on the aarch64 builder by
// tools/card-ffi/ucx_probe.py, never part of the workspace or the train). Rust is the point: the claim under test is
// about the handler Rust's std installs for SIGSEGV/SIGBUS at start-up, with an alternate signal stack for `main`.
//
//   f45_canary run   [--no-ucx] [--global] [--setenv K=V,...] [--modify K=V,...] [--preload LIB]
//   f45_canary child (same flags; spawned by `run`)
//
// `run` loads the UCX built from the vendored 1.22.0 tarball (dlopen of $NVSTX_UCP_LIB, RTLD_NOW|RTLD_LOCAL unless
// --global; the `linked` build also has libucp as DT_NEEDED), calls ucp_config_read, ucp_init and ucp_worker_create,
// and prints one JSON line per stage with the disposition of every watched signal (handler owner by dladdr, flags),
// the alternate signal stack, the owner of the GOT entries of the memory functions UCM hooks (reloc mode), the first
// code bytes of libc's mmap (bistro mode) and the thread list. It then re-executes itself as `child`, which does the
// same initialisation and overflows the main thread's stack. The verdict is PASS only when the child's stderr has
// Rust's "has overflowed its stack" message and SIGSEGV and SIGBUS are owned by this executable at every stage of
// both processes. --setenv applies settings with setenv() before the dlopen (the in-process apply point; the child
// applies them itself, they are not inherited); --modify applies them with ucp_config_modify() after the load (the
// path NIXL uses for its own UCX settings); environment variables set before exec need no flag. --no-ucx loads
// nothing: the positive control that the canary sees Rust's message at all. --preload LIB dlopens LIB first (after
// --setenv), as a provider loads the shim: with the shim built NVSTX_UCX_NIXL=ON, its DT_NEEDED NIXL and UCX load
// then, and the later dlopen of $NVSTX_UCP_LIB finds the same libucp (S0.9 task 4, probe B).
//
// SEAM-10 INV-FFI-12: runs only against the UCX built from the pinned, vendored 1.22.0 tarball; the process-global
// settings it qualifies are the ones proposed for vendor-pins.toml (task 4, F45).
#![allow(unconditional_recursion)]

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitCode};

const RTLD_NOW: c_int = 2;
const RTLD_NOLOAD: c_int = 4;
const RTLD_GLOBAL: c_int = 0x100;
const OVERFLOW_MSG: &str = "has overflowed its stack";
/// Linux generic signal numbers (aarch64 and x86_64 agree for these).
const SIGNALS: &[(&str, c_int)] = &[
    ("HUP", 1),
    ("ILL", 4),
    ("ABRT", 6),
    ("BUS", 7),
    ("FPE", 8),
    ("USR1", 10),
    ("SEGV", 11),
    ("USR2", 12),
    ("PIPE", 13),
    ("ALRM", 14),
];

/// glibc `struct sigaction` on aarch64 and x86_64 Linux.
#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: c_int,
    restorer: usize,
}

#[repr(C)]
struct StackT {
    sp: *mut c_void,
    flags: c_int,
    size: usize,
}

#[repr(C)]
struct DlInfo {
    fname: *const c_char,
    fbase: *mut c_void,
    sname: *const c_char,
    saddr: *mut c_void,
}

unsafe extern "C" {
    fn dlopen(file: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, sym: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
    fn dladdr(addr: *const c_void, info: *mut DlInfo) -> c_int;
    fn sigaction(sig: c_int, act: *const SigAction, old: *mut SigAction) -> c_int;
    fn sigaltstack(ss: *const StackT, old: *mut StackT) -> c_int;
    fn setenv(key: *const c_char, val: *const c_char, overwrite: c_int) -> c_int;
    // the memory functions UCM hooks; only their addresses are taken (through this executable's GOT)
    fn mmap(a: *mut c_void, l: usize, p: c_int, f: c_int, fd: c_int, o: i64) -> *mut c_void;
    fn munmap(a: *mut c_void, l: usize) -> c_int;
    fn mremap(a: *mut c_void, o: usize, n: usize, f: c_int, ...) -> *mut c_void;
    fn madvise(a: *mut c_void, l: usize, adv: c_int) -> c_int;
    fn brk(a: *mut c_void) -> c_int;
    fn sbrk(i: isize) -> *mut c_void;
    fn shmat(id: c_int, a: *const c_void, f: c_int) -> *mut c_void;
    fn shmdt(a: *const c_void) -> c_int;
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn realloc(p: *mut c_void, n: usize) -> *mut c_void;
}

type ConfigRead = unsafe extern "C" fn(*const c_char, *const c_char, *mut *mut c_void) -> i8;
type ConfigModify = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> i8;
type ConfigRelease = unsafe extern "C" fn(*mut c_void);
type GetVersion = unsafe extern "C" fn(*mut c_uint, *mut c_uint, *mut c_uint);
type InitVersion =
    unsafe extern "C" fn(c_uint, c_uint, *const u64, *const c_void, *mut *mut c_void) -> i8;
type WorkerCreate = unsafe extern "C" fn(*mut c_void, *const u64, *mut *mut c_void) -> i8;
type Destroy = unsafe extern "C" fn(*mut c_void);
type StatusString = unsafe extern "C" fn(i8) -> *const c_char;

struct Opts {
    child: bool,
    no_ucx: bool,
    global: bool,
    setenv: Vec<(String, String)>,
    modify: Vec<(String, String)>,
    preload: Option<String>,
    raw: Vec<String>,
}

fn parse_kv(s: &str) -> Vec<(String, String)> {
    s.split(',')
        .filter(|e| !e.is_empty())
        .map(|e| match e.split_once('=') {
            Some((k, v)) => (k.to_owned(), v.to_owned()),
            None => (e.to_owned(), String::new()),
        })
        .collect()
}

fn parse_opts() -> Opts {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut o = Opts {
        child: raw.first().map(String::as_str) == Some("child"),
        no_ucx: false,
        global: false,
        setenv: vec![],
        modify: vec![],
        preload: None,
        raw: raw.iter().skip(1).cloned().collect(),
    };
    let mut it = raw.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--no-ucx" => o.no_ucx = true,
            "--global" => o.global = true,
            "--setenv" => o.setenv = parse_kv(it.next().map_or("", String::as_str)),
            "--modify" => o.modify = parse_kv(it.next().map_or("", String::as_str)),
            "--preload" => o.preload = it.next().cloned(),
            other => panic!("unknown argument {other}"),
        }
    }
    o
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn cstr(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: ownership: the C string is owned by the dynamic loader or UCX; bounds: NUL-terminated by contract;
    // aliasing: read only; lifetime: copied out before any further loader call.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// (object file, symbol, object base) of an address, from dladdr.
fn owner(addr: usize) -> (String, String, usize) {
    let mut info = DlInfo {
        fname: std::ptr::null(),
        fbase: std::ptr::null_mut(),
        sname: std::ptr::null(),
        saddr: std::ptr::null_mut(),
    };
    // SAFETY: ownership: info is a local out-parameter; bounds: glibc writes one Dl_info; aliasing: exclusive;
    // lifetime: the strings it points to belong to the loaded objects, copied at once.
    let found = unsafe { dladdr(addr as *const c_void, &mut info) };
    if found == 0 {
        return ("?".into(), String::new(), 0);
    }
    (cstr(info.fname), cstr(info.sname), info.fbase as usize)
}

fn self_base() -> usize {
    owner(main as *const () as usize).2
}

/// The GOT values of the hooked memory functions as this executable sees them (reloc-mode hooks rewrite them).
#[inline(never)]
fn got_entries() -> Vec<(&'static str, usize)> {
    std::hint::black_box(vec![
        ("mmap", mmap as *const () as usize),
        ("munmap", munmap as *const () as usize),
        ("mremap", mremap as *const () as usize),
        ("madvise", madvise as *const () as usize),
        ("brk", brk as *const () as usize),
        ("sbrk", sbrk as *const () as usize),
        ("shmat", shmat as *const () as usize),
        ("shmdt", shmdt as *const () as usize),
        ("malloc", malloc as *const () as usize),
        ("free", free as *const () as usize),
        ("realloc", realloc as *const () as usize),
    ])
}

fn libc_sym(name: &str) -> usize {
    let lib = CString::new("libc.so.6").expect("no NUL");
    let sym = CString::new(name).expect("no NUL");
    // SAFETY: ownership: RTLD_NOLOAD returns the already loaded libc, adds a reference never dropped; bounds: none;
    // aliasing: none; lifetime: libc lives for the process.
    let h = unsafe { dlopen(lib.as_ptr(), RTLD_NOW | RTLD_NOLOAD) };
    if h.is_null() {
        return 0;
    }
    // SAFETY: ownership: h is a valid handle; bounds: sym is NUL-terminated; aliasing: none; lifetime: the address
    // stays valid while libc is loaded (always).
    unsafe { dlsym(h, sym.as_ptr()) as usize }
}

fn code_bytes(addr: usize) -> String {
    if addr == 0 {
        return String::new();
    }
    let mut s = String::new();
    for i in 0..16 {
        // SAFETY: ownership: libc's text, mapped r-x for the process lifetime; bounds: 16 bytes at a function entry,
        // inside its text segment; aliasing: read only (bistro writes happen only inside UCX calls, not concurrently);
        // lifetime: libc is never unloaded.
        let b = unsafe { std::ptr::read_volatile((addr + i) as *const u8) };
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn threads() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/proc/self/task")
        .map(|d| {
            d.filter_map(Result::ok)
                .map(|e| {
                    let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
                    comm.trim().to_owned()
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// One stage record; returns (json, segv_and_bus_owned_by_this_executable).
fn stage(name: &str, base: usize) -> (String, bool) {
    let mut sigs = Vec::new();
    let mut self_owned = true;
    for (sname, signo) in SIGNALS {
        let mut old = SigAction {
            handler: 0,
            mask: [0; 16],
            flags: 0,
            restorer: 0,
        };
        // SAFETY: ownership: old is a local out-parameter; bounds: glibc writes one struct sigaction (layout above);
        // aliasing: exclusive; lifetime: read before return. A null act only queries.
        let rc = unsafe { sigaction(*signo, std::ptr::null(), &mut old) };
        let who = match old.handler {
            0 => "SIG_DFL".to_owned(),
            1 => "SIG_IGN".to_owned(),
            h => {
                let (file, sym, fbase) = owner(h);
                if fbase == base {
                    format!("self:{sym}")
                } else {
                    format!("{file}:{sym}")
                }
            }
        };
        if (*sname == "SEGV" || *sname == "BUS") && !who.starts_with("self:") {
            self_owned = false;
        }
        sigs.push(format!(
            "{}:{{\"rc\":{rc},\"handler\":\"0x{:x}\",\"owner\":{},\"flags\":\"0x{:x}\"}}",
            json_str(sname),
            old.handler,
            json_str(&who),
            old.flags
        ));
    }
    let mut ss = StackT {
        sp: std::ptr::null_mut(),
        flags: 0,
        size: 0,
    };
    // SAFETY: ownership: ss is a local out-parameter; bounds: one stack_t; aliasing: exclusive; lifetime: read now.
    let ss_rc = unsafe { sigaltstack(std::ptr::null(), &mut ss) };
    let got: Vec<String> = got_entries()
        .into_iter()
        .map(|(f, a)| {
            let real = libc_sym(f);
            let (file, sym, _) = owner(a);
            format!(
                "{}:{{\"got_owner\":{},\"is_libc\":{}}}",
                json_str(f),
                json_str(&format!("{file}:{sym}")),
                a == real
            )
        })
        .collect();
    let libc_mmap = libc_sym("mmap");
    let json = format!(
        "{{\"stage\":{},\"pid\":{},\"signals\":{{{}}},\"altstack\":{{\"rc\":{ss_rc},\"sp\":\"{:p}\",\"size\":{},\"flags\":{}}},\"got\":{{{}}},\"libc_mmap_code\":{},\"threads\":[{}],\"segv_bus_self\":{self_owned}}}",
        json_str(name),
        std::process::id(),
        sigs.join(","),
        ss.sp,
        ss.size,
        ss.flags,
        got.join(","),
        json_str(&code_bytes(libc_mmap)),
        threads()
            .iter()
            .map(|t| json_str(t))
            .collect::<Vec<_>>()
            .join(",")
    );
    (json, self_owned)
}

struct Ucp {
    handle: *mut c_void,
}

impl Ucp {
    fn sym<T: Copy>(&self, name: &str) -> T {
        let c = CString::new(name).expect("no NUL");
        // SAFETY: ownership: handle is the libucp handle, never closed; bounds: c is NUL-terminated; aliasing: none;
        // lifetime: the symbol lives while libucp is loaded (the whole process).
        let p = unsafe { dlsym(self.handle, c.as_ptr()) };
        assert!(!p.is_null(), "dlsym {name}: {}", cstr(unsafe_dlerror()));
        assert_eq!(std::mem::size_of::<T>(), std::mem::size_of::<*mut c_void>());
        // SAFETY: ownership: a code address; bounds: T is a function pointer type of pointer size (asserted);
        // aliasing: none; lifetime: as above. The signature matches UCX 1.22.0's ucp.h declaration.
        unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) }
    }
}

fn unsafe_dlerror() -> *const c_char {
    // SAFETY: ownership: glibc's thread-local message; bounds: NUL-terminated; aliasing: read only; lifetime: until
    // the next loader call, copied by the caller at once.
    unsafe { dlerror() }
}

fn status_text(ucp: &Ucp, st: i8) -> String {
    let f: StatusString = ucp.sym("ucs_status_string");
    // SAFETY: ownership: UCX returns a static string; bounds: NUL-terminated; aliasing: read only; lifetime: static.
    cstr(unsafe { f(st) })
}

/// Loads UCX and initialises a context and a worker, emitting stage lines through `emit`.
fn init_ucx(
    o: &Opts,
    base: usize,
    emit: &mut dyn FnMut(String, bool),
) -> Option<(Ucp, *mut c_void, *mut c_void)> {
    for (k, v) in &o.setenv {
        let (k, v) = (
            CString::new(k.as_str()).expect("no NUL"),
            CString::new(v.as_str()).expect("no NUL"),
        );
        // SAFETY: ownership: glibc copies both strings; bounds: NUL-terminated; aliasing: the process is still
        // single-threaded here (before any library that starts threads is loaded); lifetime: copied by setenv.
        let rc = unsafe { setenv(k.as_ptr(), v.as_ptr(), 1) };
        emit(
            format!(
                "{{\"setenv\":{},\"rc\":{rc}}}",
                json_str(&k.to_string_lossy())
            ),
            true,
        );
    }
    if let Some(pre) = &o.preload {
        let c = CString::new(pre.as_str()).expect("no NUL");
        // SAFETY: ownership: the handle is kept for the process lifetime (never dlclose, INV-FFI-33); bounds:
        // NUL-terminated path; aliasing: none; lifetime: process.
        let h = unsafe { dlopen(c.as_ptr(), RTLD_NOW) };
        assert!(!h.is_null(), "dlopen {pre}: {}", cstr(unsafe_dlerror()));
        let (j, s) = stage("after_preload", base);
        emit(j, s);
    }
    if o.no_ucx {
        return None;
    }
    let path = std::env::var("NVSTX_UCP_LIB").expect("NVSTX_UCP_LIB names libucp.so.0");
    let c = CString::new(path.clone()).expect("no NUL");
    let flags = RTLD_NOW | if o.global { RTLD_GLOBAL } else { 0 };
    // SAFETY: ownership: the handle is kept for the process lifetime (never dlclose, as INV-FFI-33 for the shim);
    // bounds: NUL-terminated path; aliasing: none; lifetime: process.
    let handle = unsafe { dlopen(c.as_ptr(), flags) };
    assert!(
        !handle.is_null(),
        "dlopen {path}: {}",
        cstr(unsafe_dlerror())
    );
    let ucp = Ucp { handle };
    let (j, s) = stage("after_load", base);
    emit(j, s);

    let get_version: GetVersion = ucp.sym("ucp_get_version");
    let (mut major, mut minor, mut release) = (0, 0, 0);
    // SAFETY: ownership: three local out-parameters; bounds: one c_uint each; aliasing: exclusive; lifetime: now.
    unsafe { get_version(&mut major, &mut minor, &mut release) };
    emit(
        format!("{{\"ucp_version\":\"{major}.{minor}.{release}\"}}"),
        true,
    );

    let config_read: ConfigRead = ucp.sym("ucp_config_read");
    let mut config: *mut c_void = std::ptr::null_mut();
    // SAFETY: ownership: UCX allocates the config, released below; bounds: null prefix and file mean "UCX_" and no
    // file; aliasing: exclusive out-parameter; lifetime: until ucp_config_release.
    let st = unsafe { config_read(std::ptr::null(), std::ptr::null(), &mut config) };
    assert_eq!(st, 0, "ucp_config_read: {}", status_text(&ucp, st));
    let modify: ConfigModify = ucp.sym("ucp_config_modify");
    for (k, v) in &o.modify {
        let (ck, cv) = (
            CString::new(k.as_str()).expect("no NUL"),
            CString::new(v.as_str()).expect("no NUL"),
        );
        // SAFETY: ownership: config is live; bounds: NUL-terminated strings, copied by UCX; aliasing: exclusive use
        // of config on this thread; lifetime: config lives until released below.
        let st = unsafe { modify(config, ck.as_ptr(), cv.as_ptr()) };
        emit(
            format!(
                "{{\"ucp_config_modify\":{},\"value\":{},\"status\":{}}}",
                json_str(k),
                json_str(v),
                json_str(&status_text(&ucp, st))
            ),
            true,
        );
    }

    // ucp_params_t with field_mask = FEATURES and NIXL's feature set (RMA | AMO32 | AMO64 | AM); zero beyond.
    let mut params = [0u64; 64];
    params[0] = 1;
    params[1] = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 6);
    let init: InitVersion = ucp.sym("ucp_init_version");
    let mut context: *mut c_void = std::ptr::null_mut();
    // SAFETY: ownership: UCX allocates the context, cleaned up by the caller; bounds: params is 512 zeroed bytes,
    // larger than ucp_params_t, read only up to field_mask's fields; aliasing: exclusive; lifetime: until ucp_cleanup.
    let st = unsafe { init(major, minor, params.as_ptr(), config, &mut context) };
    assert_eq!(st, 0, "ucp_init: {}", status_text(&ucp, st));
    let release_config: ConfigRelease = ucp.sym("ucp_config_release");
    // SAFETY: ownership: config is ours and no longer used; bounds: n/a; aliasing: none; lifetime: ends here.
    unsafe { release_config(config) };
    let (j, s) = stage("after_ucp_init", base);
    emit(j, s);

    let worker_create: WorkerCreate = ucp.sym("ucp_worker_create");
    let wparams = [0u64; 64]; // field_mask = 0: every worker default
    let mut worker: *mut c_void = std::ptr::null_mut();
    // SAFETY: ownership: UCX allocates the worker, destroyed by the caller; bounds: 512 zeroed bytes, field_mask 0;
    // aliasing: exclusive; lifetime: until ucp_worker_destroy.
    let st = unsafe { worker_create(context, wparams.as_ptr(), &mut worker) };
    assert_eq!(st, 0, "ucp_worker_create: {}", status_text(&ucp, st));
    let (j, s) = stage("after_worker_create", base);
    emit(j, s);
    Some((ucp, context, worker))
}

#[inline(never)]
fn recurse(depth: u64) -> u64 {
    let buf = std::hint::black_box([depth as u8; 4096]);
    recurse(depth + 1).wrapping_add(u64::from(buf[17]))
}

fn child(o: &Opts) -> ExitCode {
    let base = self_base();
    let (j, _) = stage("child_start", base);
    eprintln!("{j}");
    // the context and worker stay alive (never cleaned up) while the stack overflows
    let _kept = init_ucx(o, base, &mut |j, _| eprintln!("{j}"));
    eprintln!("{{\"child\":\"overflowing the main thread stack\"}}");
    let n = recurse(0);
    eprintln!("{{\"child\":\"returned from recursion (unexpected)\",\"n\":{n}}}");
    ExitCode::from(3)
}

fn run(o: &Opts) -> ExitCode {
    let base = self_base();
    let mut all_self = true;
    let (j, s) = stage("start", base);
    println!("{j}");
    all_self &= s;
    let kept = init_ucx(o, base, &mut |j, s| {
        println!("{j}");
        all_self &= s;
    });

    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.arg("child").args(&o.raw);
    for (k, _) in &o.setenv {
        cmd.env_remove(k); // the child applies --setenv itself, before its own dlopen
    }
    let out = cmd.output().expect("spawn child");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let child_self = !stderr.contains("\"segv_bus_self\":false");
    let rust_msg = stderr.contains(OVERFLOW_MSG);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut cut = stdout.len().saturating_sub(8000); // UCX logs to stdout; its debug log is long
    while !stdout.is_char_boundary(cut) {
        cut += 1;
    }
    let tail = &stdout[cut..];
    println!(
        "{{\"child_exit\":{},\"child_signal\":{},\"child_stderr\":{},\"child_stdout_tail\":{}}}",
        out.status.code().map_or("null".into(), |c| c.to_string()),
        out.status.signal().map_or("null".into(), |c| c.to_string()),
        json_str(&stderr),
        json_str(tail)
    );

    if let Some((ucp, context, worker)) = kept {
        let wd: Destroy = ucp.sym("ucp_worker_destroy");
        let cl: Destroy = ucp.sym("ucp_cleanup");
        // SAFETY: ownership: worker and context were created above and are not used again; bounds: n/a; aliasing:
        // none; lifetime: both end here, the worker first as UCX requires.
        unsafe { wd(worker) };
        // SAFETY: as above; the context outlived its only worker.
        unsafe { cl(context) };
        let (j, s) = stage("after_cleanup", base);
        println!("{j}");
        all_self &= s;
    }
    let pass = rust_msg && child_self && all_self;
    println!(
        "F45 CANARY VERDICT={} rust_overflow_message={rust_msg} parent_segv_bus_self={all_self} child_segv_bus_self={child_self} child_signal={} args={}",
        if pass { "PASS" } else { "FAIL" },
        out.status.signal().map_or("none".into(), |c| c.to_string()),
        json_str(&o.raw.join(" "))
    );
    if pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let o = parse_opts();
    if o.child { child(&o) } else { run(&o) }
}
