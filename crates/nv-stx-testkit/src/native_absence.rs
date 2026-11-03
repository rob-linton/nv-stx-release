//! CT-FFI-11 oracle (SEAM-10 §10; INV-FFI-13): whether a process has loaded the NVIDIA shim, a vendor or RDMA
//! library, pinned memory or a device context. Test support only; Linux `/proc` and glibc `LD_DEBUG=files`.
//!
//! Two independent views:
//!
//! - **In process:** [`observe_self`] reads `/proc/self/{maps,status,fd}`, for a test binary that links the same
//!   crate graph as the service.
//! - **The artifact:** [`loaded_objects`] parses the dynamic loader's own `LD_DEBUG=files` report over the whole
//!   life of the real binary. It covers DT_NEEDED and `dlopen` alike.
//!
//! nv-stx's only `dlopen` is `dlopen("/proc/self/fd/N")` of an admitted artifact
//! (`nv-stx-nvidia-sys::loader::ShimHandle::open`, and `nv-stx-fabric-sys::loader::FabricHandle::open` for the
//! fabric shim), so the loader never sees the shim's file name. A
//! `/proc/self/fd/` object therefore counts as a native load too.

use std::path::{Path, PathBuf};

/// File-name markers of the NVIDIA shim, the fabric shim (SEAM-10 §3.24) and the vendor and RDMA stacks a data
/// service must not map unless an admitted profile activates a native provider.
pub const VENDOR_MARKERS: &[&str] = &[
    "nvstx_nvidia_shim",
    "nvstx_fabric_shim",
    "libdoca",
    "libnixl",
    "libcuobj",
    "libucp",
    "libucs",
    "libuct",
    "libibverbs",
    "libmlx5",
    "librdmacm",
    "libefa",
    "libfabric",
];

/// Device-file prefixes a DOCA, verbs or VFIO device context holds open.
pub const DEVICE_PREFIXES: &[&str] = &["/dev/infiniband/", "/dev/vfio/"];

/// The path a `dlopen` of an admitted artifact goes through (`ShimHandle::open`).
pub const FD_PATH_PREFIX: &str = "/proc/self/fd/";

/// Whether `name` (a path or file name) carries a vendor marker.
pub fn is_vendor(name: &str) -> bool {
    let file = Path::new(name)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or(name);
    VENDOR_MARKERS.iter().any(|m| file.contains(m))
}

/// The distinct mapped files in `/proc/<pid>/maps` text whose name carries a vendor marker.
pub fn vendor_mappings(maps: &str) -> Vec<String> {
    mapped_files(maps)
        .into_iter()
        .filter(|p| is_vendor(p))
        .collect()
}

/// The distinct file paths mapped in `/proc/<pid>/maps` text, in order of first appearance. The sixth field is the
/// path; anonymous and pseudo mappings (`[heap]`, `[vdso]`) have none.
pub fn mapped_files(maps: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in maps.lines() {
        let path = line.split_whitespace().nth(5).unwrap_or("");
        if path.starts_with('/') && !out.iter().any(|p| p == path) {
            out.push(path.to_string());
        }
    }
    out
}

/// `VmLck` from `/proc/<pid>/status` text, in KiB; `None` if the line is absent or unreadable.
pub fn locked_kib(status: &str) -> Option<u64> {
    status.lines().find_map(|l| {
        let rest = l.strip_prefix("VmLck:")?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

/// The descriptor targets that are device contexts ([`DEVICE_PREFIXES`]).
pub fn device_handles<I: IntoIterator<Item = PathBuf>>(targets: I) -> Vec<String> {
    targets
        .into_iter()
        .filter_map(|t| t.to_str().map(str::to_string))
        .filter(|t| DEVICE_PREFIXES.iter().any(|p| t.starts_with(p)))
        .collect()
}

/// One object the dynamic loader reported loading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedObject {
    /// The name or path the loader resolved (`file=` field).
    pub file: String,
    /// True for a `dlopen` ("dynamically loaded by"), false for a DT_NEEDED dependency ("needed by").
    pub dynamic: bool,
}

/// Every object in glibc `LD_DEBUG=files` output, as `file=<path> [<ns>];  needed by …` or `… dynamically loaded
/// by …` lines. Lines of other shapes (`calling init`, `calling fini`) are ignored.
pub fn loaded_objects(ld_debug: &str) -> Vec<LoadedObject> {
    ld_debug
        .lines()
        .filter_map(|l| {
            let rest = &l[l.find("file=")? + "file=".len()..];
            let file = rest.split(" [").next()?.trim();
            let dynamic = if rest.contains("dynamically loaded by") {
                true
            } else if rest.contains("needed by") {
                false
            } else {
                return None;
            };
            (!file.is_empty()).then(|| LoadedObject {
                file: file.to_string(),
                dynamic,
            })
        })
        .collect()
}

/// The native loads among `objects`: a vendor-named object, or any object loaded through a `/proc/self/fd/` path.
pub fn native_loads(objects: &[LoadedObject]) -> Vec<LoadedObject> {
    objects
        .iter()
        .filter(|o| is_vendor(&o.file) || o.file.starts_with(FD_PATH_PREFIX))
        .cloned()
        .collect()
}

/// One run of a real binary under `LD_DEBUG=files`.
#[derive(Clone, Debug)]
pub struct TracedRun {
    /// Whether the process exited with status 0.
    pub success: bool,
    /// Its exit code; `None` when a signal ended it.
    pub code: Option<i32>,
    /// Every object the loader reported.
    pub objects: Vec<LoadedObject>,
}

impl TracedRun {
    /// Health: the loader's report lists the C library; otherwise the trace never ran (secure mode, a non-glibc
    /// loader, a changed format) and the run is NO DATA.
    pub fn harness_healthy(&self) -> bool {
        self.objects.iter().any(|o| {
            Path::new(&o.file)
                .file_name()
                .and_then(|f| f.to_str())
                .is_some_and(|f| f.starts_with("libc.so"))
        })
    }

    /// The native loads of the run ([`native_loads`]).
    pub fn native_loads(&self) -> Vec<LoadedObject> {
        native_loads(&self.objects)
    }
}

/// Runs `exe` with `args` and `LD_DEBUG=files`, `extra_env` added, and parses the loader's report from its stderr.
/// The binary's own stderr lines are interleaved there and ignored by the parser.
pub fn run_traced(
    exe: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> std::io::Result<TracedRun> {
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args)
        .env("LD_DEBUG", "files")
        .env_remove("LD_DEBUG_OUTPUT");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output()?;
    Ok(TracedRun {
        success: out.status.success(),
        code: out.status.code(),
        objects: loaded_objects(&String::from_utf8_lossy(&out.stderr)),
    })
}

/// As [`run_traced`], for a server binary that reports `READY=1` and then serves until `SIGTERM` (D36 D9-1a): the run
/// gets its own `NOTIFY_SOCKET` (an `AF_UNIX` datagram socket in a scratch directory), waits at most `ready_timeout`
/// for `READY=1`, sends `SIGTERM`, and waits for the exit. The child is killed on every early return, so a failed test
/// leaves no server behind.
///
/// # Errors
/// An I/O error for a harness failure (no scratch directory, no notify socket, no spawn). A child that exits before
/// `READY=1` is an error naming its status (a product failure); one still running without `READY=1` after the timeout
/// is an error prefixed `harness:` (NO DATA).
pub fn run_traced_until_ready(
    exe: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    ready_timeout: std::time::Duration,
) -> std::io::Result<TracedRun> {
    use std::io::{Error, Read};
    use std::os::unix::net::UnixDatagram;
    use std::time::Instant;

    struct KillOnDrop(Option<std::process::Child>);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            if let Some(c) = self.0.as_mut() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    // unique per process and per call (no wall clock: SEAM-01 clippy `disallowed-methods`)
    static RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "nvstx-ready-{}-{}",
        std::process::id(),
        RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path)?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args)
        .env("LD_DEBUG", "files")
        .env_remove("LD_DEBUG_OUTPUT")
        .env("NOTIFY_SOCKET", &notify_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut guard = KillOnDrop(Some(cmd.spawn()?));
    let stderr = guard
        .0
        .as_mut()
        .and_then(|c| c.stderr.take())
        .ok_or_else(|| Error::other("harness: no stderr pipe"))?;
    // drained on its own thread so a chatty loader report can never fill the pipe and block the child
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let mut stderr = stderr;
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let deadline = Instant::now() + ready_timeout;
    let mut ready = false;
    let mut buf = [0u8; 4096];
    while !ready {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        notify.set_read_timeout(Some(left.min(std::time::Duration::from_millis(200))))?;
        match notify.recv(&mut buf) {
            Ok(n) => {
                ready = String::from_utf8_lossy(buf.get(..n).unwrap_or_default())
                    .lines()
                    .any(|l| l == "READY=1");
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(e),
        }
        if !ready
            && let Some(status) = guard
                .0
                .as_mut()
                .map(std::process::Child::try_wait)
                .transpose()?
                .flatten()
        {
            return Err(Error::other(format!("exited before READY=1 with {status}")));
        }
    }
    if !ready {
        return Err(Error::other(format!(
            "harness: no READY=1 within {ready_timeout:?} from a running child (NO DATA)"
        )));
    }
    // the child stays inside the kill guard on every path, including a failed pid conversion or SIGTERM
    let id = guard
        .0
        .as_ref()
        .map(std::process::Child::id)
        .ok_or_else(|| Error::other("harness: child lost"))?;
    let pid = rustix::process::Pid::from_raw(i32::try_from(id).map_err(Error::other)?)
        .ok_or_else(|| Error::other("harness: pid 0"))?;
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).map_err(Error::from)?;
    let stop_deadline = Instant::now() + std::time::Duration::from_secs(20);
    let status = loop {
        if let Some(s) = guard
            .0
            .as_mut()
            .map(std::process::Child::try_wait)
            .transpose()?
            .flatten()
        {
            break s;
        }
        if Instant::now() >= stop_deadline {
            return Err(Error::other("did not exit within 20 s of SIGTERM"));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    guard.0 = None;
    let log = reader.join().unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(TracedRun {
        success: status.success(),
        code: status.code(),
        objects: loaded_objects(&log),
    })
}

/// What `/proc/self` shows about native state, with the harness-health facts that make it trustworthy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeObservation {
    /// Vendor-named mapped files.
    pub vendor_mappings: Vec<String>,
    /// Locked memory in KiB (`VmLck`).
    pub locked_kib: u64,
    /// Open device-context descriptors.
    pub device_handles: Vec<String>,
    /// Health: the number of distinct mapped files (at least the executable when the read worked).
    pub mapped_file_count: usize,
    /// Health: the number of open descriptors seen.
    pub fd_count: usize,
}

impl NativeObservation {
    /// No shim or vendor library, no pinned memory and no device context.
    pub fn is_clean(&self) -> bool {
        self.vendor_mappings.is_empty() && self.locked_kib == 0 && self.device_handles.is_empty()
    }

    /// Whether the reads saw a live process at all: at least one mapped file and three descriptors.
    pub fn harness_healthy(&self) -> bool {
        self.mapped_file_count >= 1 && self.fd_count >= 3
    }
}

/// Reads this process's `/proc/self/{maps,status,fd}`.
pub fn observe_self() -> std::io::Result<NativeObservation> {
    let maps = std::fs::read_to_string("/proc/self/maps")?;
    let status = std::fs::read_to_string("/proc/self/status")?;
    let locked = locked_kib(&status).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "no VmLck line in /proc/self/status",
        )
    })?;
    let mut targets = Vec::new();
    for e in std::fs::read_dir("/proc/self/fd")? {
        // A descriptor may close between readdir and readlink (the read_dir handle itself); skip it.
        if let Ok(t) = std::fs::read_link(e?.path()) {
            targets.push(t);
        }
    }
    let fd_count = targets.len();
    Ok(NativeObservation {
        vendor_mappings: vendor_mappings(&maps),
        locked_kib: locked,
        device_handles: device_handles(targets),
        mapped_file_count: mapped_files(&maps).len(),
        fd_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAPS: &str = "\
5581c000-5581d000 r--p 00000000 fd:01 1234  /usr/lib/nv-stx/nv-stx-storage
7f00a000-7f00b000 r-xp 00000000 fd:01 99    /usr/lib/x86_64-linux-gnu/libc.so.6
7f00b000-7f00c000 r--p 00010000 fd:01 99    /usr/lib/x86_64-linux-gnu/libc.so.6
7ffd0000-7ffd1000 rw-p 00000000 00:00 0     [stack]
7f00c000-7f00d000 rw-p 00000000 00:00 0
";

    #[test]
    fn a_clean_map_has_no_vendor_file_and_the_shim_is_found() {
        assert_eq!(vendor_mappings(MAPS), Vec::<String>::new());
        assert_eq!(
            mapped_files(MAPS).len(),
            2,
            "pseudo and anonymous mappings are not files"
        );
        let loaded = format!(
            "{MAPS}7f10a000-7f10b000 r-xp 00000000 fd:01 77 /tmp/nvstx-live-1/libnvstx_nvidia_shim.so.1\n\
             7f20a000-7f20b000 r-xp 00000000 fd:01 78 /opt/mellanox/doca/lib/libdoca_common.so.2\n\
             7f30a000-7f30b000 r-xp 00000000 fd:01 79 /usr/lib/aarch64-linux-gnu/libibverbs.so.1.14\n"
        );
        assert_eq!(
            vendor_mappings(&loaded),
            vec![
                "/tmp/nvstx-live-1/libnvstx_nvidia_shim.so.1".to_string(),
                "/opt/mellanox/doca/lib/libdoca_common.so.2".to_string(),
                "/usr/lib/aarch64-linux-gnu/libibverbs.so.1.14".to_string(),
            ]
        );
        // A marker in a directory name alone is not a vendor file.
        assert!(!is_vendor("/home/libdoca_notes/readme.so"));
        // The fabric shim (SEAM-10 §3.24) is a native load too.
        assert!(is_vendor("/opt/nv-stx/lib/libnvstx_fabric_shim.so.0"));
        assert!(!is_vendor("/home/nvstx_fabric_shim_notes/readme.txt"));
    }

    #[test]
    fn locked_memory_and_device_handles_are_read() {
        let status =
            "Name:\tnv-stx-storage\nVmPeak:\t  1000 kB\nVmLck:\t       0 kB\nVmPin:\t 0 kB\n";
        assert_eq!(locked_kib(status), Some(0));
        assert_eq!(locked_kib("VmLck:\t    8192 kB\n"), Some(8192));
        assert_eq!(locked_kib("Name:\tx\n"), None);
        let fds = [
            "/dev/null",
            "socket:[1234]",
            "/dev/infiniband/uverbs0",
            "/dev/vfio/12",
            "/dev/pts/1",
        ]
        .map(PathBuf::from);
        assert_eq!(
            device_handles(fds),
            vec![
                "/dev/infiniband/uverbs0".to_string(),
                "/dev/vfio/12".to_string()
            ]
        );
        assert!(device_handles(["/dev/null", "/dev/pts/1"].map(PathBuf::from)).is_empty());
    }

    #[test]
    fn ld_debug_files_lines_are_parsed_and_native_loads_found() {
        // glibc 2.35 shape (Ubuntu 22.04); the pid prefix and spacing vary between releases.
        let out = "\
     41:\tfile=libgcc_s.so.1 [0];  needed by ./nv-stx-storage [0]
     41:\tfile=libgcc_s.so.1 [0];  generating link map
     41:\tfile=libc.so.6 [0];  needed by ./nv-stx-storage [0]
     41:\tcalling init: /lib/x86_64-linux-gnu/libc.so.6
     41:\tfile=/proc/self/fd/7 [0];  dynamically loaded by ./t [0]
     41:\tfile=libibverbs.so.1 [0];  needed by /proc/self/fd/7 [0]
";
        let objs = loaded_objects(out);
        assert_eq!(
            objs.len(),
            4,
            "the generating-link-map and init lines are not loads: {objs:?}"
        );
        assert!(objs.iter().any(|o| o.file == "libc.so.6" && !o.dynamic));
        let native = native_loads(&objs);
        assert_eq!(
            native,
            vec![
                LoadedObject {
                    file: "/proc/self/fd/7".into(),
                    dynamic: true
                },
                LoadedObject {
                    file: "libibverbs.so.1".into(),
                    dynamic: false
                },
            ]
        );
        assert!(
            native_loads(&loaded_objects(
                &out.lines().take(4).collect::<Vec<_>>().join("\n")
            ))
            .is_empty()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_test_process_is_observable_and_clean() {
        let o = observe_self().unwrap();
        assert!(
            o.harness_healthy(),
            "harness: /proc/self not readable: {o:?}"
        );
        assert!(o.is_clean(), "{o:?}");
    }
}
