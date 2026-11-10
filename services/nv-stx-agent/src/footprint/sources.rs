//! The footprint's sources and one end's sample of them (SEAM-19 0.36 §3.23).
//!
//! Every reading is a [`Reading`]: a value, or a short kebab-case reason it is unavailable. A parse never defaults to
//! 0: a missing file is `missing`, a value that is not a decimal counter `not-decimal`, an unparsable line
//! `unparsable`, a sum past `u64::MAX` `overflow`.

use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use nv_stx_config::ip_accounting::{IP_ACCOUNTING_PROPERTIES, IpSample, parse_ip_sample};

use super::{CORE_SLICE, LOG_DIR, MOUNTINFO, SMAPS_ROLLUP, STATE_DIR, TIMESYNC_FLAG};

/// A value, or why it is unavailable (a short kebab-case reason, never empty).
pub(crate) type Reading<T> = Result<T, &'static str>;

/// Where the footprint's inputs come from. [`super::HostSources`] reads the host; the tests inject a fake.
pub(crate) trait FootprintSources {
    /// The whole text of a small file (a cgroup, `/proc` or flag file).
    fn read_file(&self, path: &Path) -> io::Result<String>;
    /// `systemctl show -p <props joined by ','> -- <unit>`: its stdout, or an error when it could not run or exited
    /// non-zero.
    fn systemctl_show(&self, unit: &str, props: &[&str]) -> io::Result<String>;
    /// The apparent size in bytes of a directory tree, never following a link; any unreadable entry is an error
    /// (`missing` for an absent root, `unreadable` otherwise, `overflow` past `u64::MAX`), never a partial sum.
    fn dir_apparent_size(&self, path: &Path) -> Reading<u64>;
    /// Milliseconds on a monotonic clock; `None` when it cannot be read.
    fn monotonic_ms(&self) -> Option<u64>;
    /// Wall-clock Unix milliseconds; `None` when it cannot be read (before the epoch or past `u64`).
    fn wall_unix_millis(&self) -> Option<u64>;
    /// Whether a path exists (a flag file).
    fn path_exists(&self, path: &Path) -> bool;
}

/// The reason for a file that could not be read.
fn file_reason(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::NotFound => "missing",
        _ => "unreadable",
    }
}

/// A decimal `u64` counter: one or more ASCII digits, nothing else.
pub(super) fn decimal(s: &str) -> Reading<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("not-decimal");
    }
    s.parse::<u64>().map_err(|_| "not-decimal")
}

/// A single-value cgroup file (`memory.current`, `memory.peak`): one decimal and a trailing newline.
pub(super) fn parse_single(text: &str) -> Reading<u64> {
    decimal(text.strip_suffix('\n').unwrap_or(text))
}

/// `cpu.stat`'s `usage_usec` line.
pub(super) fn parse_cpu_usage_usec(text: &str) -> Reading<u64> {
    let mut found = None;
    for line in text.lines() {
        if let Some(("usage_usec", v)) = line.split_once(' ') {
            if found.is_some() {
                return Err("unparsable");
            }
            found = Some(decimal(v)?);
        }
    }
    found.ok_or("key-missing")
}

/// `io.stat`'s `wbytes` summed over its device lines (`MAJ:MIN rbytes=… wbytes=… …`). A file with no device line is a
/// true 0 (the kernel lists a device only after its first I/O); any line that does not parse makes the whole sum
/// unavailable, never a partial sum.
pub(super) fn parse_io_wbytes(text: &str) -> Reading<u64> {
    let mut total: u64 = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut tokens = line.split_whitespace();
        let device = tokens.next().ok_or("unparsable")?;
        let (major, minor) = device.split_once(':').ok_or("unparsable")?;
        decimal(major).map_err(|_| "unparsable")?;
        decimal(minor).map_err(|_| "unparsable")?;
        let mut wbytes = None;
        for token in tokens {
            let (key, value) = token.split_once('=').ok_or("unparsable")?;
            if key == "wbytes" {
                if wbytes.is_some() {
                    return Err("unparsable");
                }
                wbytes = Some(decimal(value)?);
            }
        }
        total = total
            .checked_add(wbytes.ok_or("unparsable")?)
            .ok_or("overflow")?;
    }
    Ok(total)
}

/// One `smaps_rollup` line (`Rss:` or `Pss:`), `<n> kB`, in bytes. Also read by `GET /v1/system/metrics`
/// (`crate::mgmt::metrics_read`), so the footprint and the exposition parse one way.
pub(crate) fn parse_smaps_bytes(text: &str, key: &str) -> Reading<u64> {
    let mut found = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            if found.is_some() {
                return Err("unparsable");
            }
            let mut parts = rest.split_whitespace();
            let (Some(n), Some("kB"), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err("unparsable");
            };
            found = Some(decimal(n)?.checked_mul(1024).ok_or("overflow")?);
        }
    }
    found.ok_or("key-missing")
}

/// Undoes `/proc/self/mountinfo`'s octal escapes (`\040` for a space).
fn unescape_mount(field: &str) -> Reading<OsString> {
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'\\' {
            let oct =
                b.get(i.checked_add(1).ok_or("unparsable")?..i.checked_add(4).ok_or("unparsable")?);
            let value = oct
                .filter(|d| d.iter().all(|x| (b'0'..=b'7').contains(x)))
                .and_then(|d| {
                    d.iter().try_fold(0u32, |acc, x| {
                        acc.checked_mul(8)?
                            .checked_add(u32::from(x.checked_sub(b'0')?))
                    })
                })
                .and_then(|v| u8::try_from(v).ok())
                .ok_or("unparsable")?;
            out.push(value);
            i = i.checked_add(4).ok_or("unparsable")?;
        } else {
            out.push(c);
            i = i.checked_add(1).ok_or("unparsable")?;
        }
    }
    Ok(OsString::from_vec(out))
}

/// The first `cgroup2` mount whose root is the hierarchy's root, from `/proc/self/mountinfo`.
pub(super) fn parse_cgroup2_mount(mountinfo: &str) -> Reading<PathBuf> {
    let mut saw_cgroup2 = false;
    for line in mountinfo.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        if post.split_whitespace().next() != Some("cgroup2") {
            continue;
        }
        saw_cgroup2 = true;
        let fields: Vec<&str> = pre.split_whitespace().collect();
        let (Some(&root), Some(&mount_point)) = (fields.get(3), fields.get(4)) else {
            return Err("unparsable");
        };
        if root == "/" {
            return Ok(PathBuf::from(unescape_mount(mount_point)?));
        }
    }
    Err(if saw_cgroup2 {
        "cgroup2-not-root"
    } else {
        "no-cgroup2-mount"
    })
}

/// `Key=value` lines of `systemctl show`; a key given twice is refused.
fn show_props(out: &str) -> Reading<Vec<(&str, &str)>> {
    let mut props: Vec<(&str, &str)> = Vec::new();
    for line in out.lines().filter(|l| !l.is_empty()) {
        let (k, v) = line.split_once('=').ok_or("unparsable")?;
        if props.iter().any(|(seen, _)| *seen == k) {
            return Err("unparsable");
        }
        props.push((k, v));
    }
    Ok(props)
}

fn prop<'a>(props: &[(&str, &'a str)], key: &str) -> Reading<&'a str> {
    props
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
        .ok_or("unreadable")
}

/// The slice's `LoadState` must be `loaded`.
fn loaded(props: &[(&str, &str)]) -> Reading<()> {
    match prop(props, "LoadState")? {
        "loaded" => Ok(()),
        _ => Err("slice-not-loaded"),
    }
}

/// The slice's `ControlGroup`: an absolute path of normal components. Empty (an inactive slice) is `slice-inactive`;
/// relative, `.`, `..`, an empty component or the root itself is `bad-control-group`.
pub(super) fn control_group(props: &[(&str, &str)]) -> Reading<String> {
    let cg = prop(props, "ControlGroup")?;
    if cg.is_empty() {
        return Err("slice-inactive");
    }
    let rest = cg.strip_prefix('/').ok_or("bad-control-group")?;
    let normal = |c: &str| !c.is_empty() && c != "." && c != ".." && !c.contains('\0');
    if rest.is_empty() || !rest.split('/').all(normal) {
        return Err("bad-control-group");
    }
    Ok(cg.to_owned())
}

/// The slice's `InvocationID`, parsed on its own (never taken from the IP accounting sample, so `IPAccounting=no`
/// blanks only the network fields).
fn invocation_id(props: &[(&str, &str)]) -> Reading<String> {
    loaded(props)?;
    match prop(props, "InvocationID")? {
        "" => Err("no-invocation-id"),
        id => Ok(id.to_owned()),
    }
}

/// The slice's cgroup directory, resolved once before the window.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CgroupDir {
    /// The `ControlGroup` property, e.g. `/nvstx.slice/nvstx-core.slice`.
    control_group: String,
    /// It joined to the cgroup2 mount point.
    dir: PathBuf,
}

/// Where the slice's cgroup files are, or why they cannot be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Location {
    cgroup: Reading<CgroupDir>,
}

/// Resolves `nvstx-core.slice`'s cgroup directory: one `systemctl show -p LoadState,ControlGroup` before the window,
/// joined to the cgroup2 mount point of `/proc/self/mountinfo`.
pub(crate) fn locate(src: &dyn FootprintSources) -> Location {
    let cgroup = (|| {
        let out = src
            .systemctl_show(CORE_SLICE, &["LoadState", "ControlGroup"])
            .map_err(|_| "systemctl-failed")?;
        let props = show_props(&out)?;
        loaded(&props)?;
        let control_group = control_group(&props)?;
        let mountinfo = src
            .read_file(Path::new(MOUNTINFO))
            .map_err(|e| file_reason(&e))?;
        let mount = parse_cgroup2_mount(&mountinfo)?;
        let relative = control_group.strip_prefix('/').ok_or("bad-control-group")?;
        Ok(CgroupDir {
            dir: mount.join(relative),
            control_group,
        })
    })();
    Location { cgroup }
}

/// Readings taken only at the window's end (point values, not deltas).
#[derive(Clone, Debug)]
pub(super) struct EndReadings {
    pub(super) rss_bytes: Reading<u64>,
    pub(super) pss_bytes: Reading<u64>,
    pub(super) state_bytes: Reading<u64>,
    pub(super) log_bytes: Reading<u64>,
}

/// One end of the measurement interval.
#[derive(Clone, Debug)]
pub(crate) struct Sample {
    pub(super) monotonic_ms: Option<u64>,
    pub(super) wall_unix_ms: Option<u64>,
    pub(super) wall_synchronized: bool,
    pub(super) memory_current: Reading<u64>,
    pub(super) memory_peak: Reading<u64>,
    pub(super) cpu_usage_usec: Reading<u64>,
    pub(super) io_wbytes: Reading<u64>,
    /// The slice's `InvocationID` at this end.
    pub(super) invocation: Reading<String>,
    /// Whether this end's `ControlGroup` is the located one (the cgroup readings belong to the slice).
    pub(super) cgroup: Reading<()>,
    pub(super) ip: IpSample,
    /// `None` in a start sample.
    pub(super) end: Option<EndReadings>,
}

impl Sample {
    /// The interval's start: the clocks, the cgroup counters, then one `systemctl show`.
    pub(crate) fn start(src: &dyn FootprintSources, at: &Location) -> Self {
        Self::take(src, at, false)
    }

    /// The interval's end: as [`Sample::start`], then the point readings (`smaps_rollup`, the state and log trees).
    pub(crate) fn end(src: &dyn FootprintSources, at: &Location) -> Self {
        Self::take(src, at, true)
    }

    fn take(src: &dyn FootprintSources, at: &Location, end: bool) -> Self {
        let monotonic_ms = src.monotonic_ms();
        let wall_unix_ms = src.wall_unix_millis();
        // The cgroup files first: the systemctl child below is charged to the same slice.
        let read = |name: &str, parse: fn(&str) -> Reading<u64>| -> Reading<u64> {
            let dir = &at.cgroup.as_ref().map_err(|r| *r)?.dir;
            let text = src
                .read_file(&dir.join(name))
                .map_err(|e| file_reason(&e))?;
            parse(&text)
        };
        let memory_current = read("memory.current", parse_single);
        let memory_peak = read("memory.peak", parse_single);
        let cpu_usage_usec = read("cpu.stat", parse_cpu_usage_usec);
        let io_wbytes = read("io.stat", parse_io_wbytes);
        let shown = src
            .systemctl_show(CORE_SLICE, &[IP_ACCOUNTING_PROPERTIES, "ControlGroup"])
            .map_err(|_| "systemctl-failed");
        let props = shown.as_deref().map_err(|r| *r).and_then(show_props);
        let invocation = props.as_deref().map_err(|r| *r).and_then(invocation_id);
        let cgroup = (|| {
            let located = at.cgroup.as_ref().map_err(|r| *r)?;
            let props = props.as_deref().map_err(|r| *r)?;
            loaded(props)?;
            if control_group(props)? == located.control_group {
                Ok(())
            } else {
                Err("cgroup-moved")
            }
        })();
        let ip = match &shown {
            Ok(out) => parse_ip_sample(out),
            Err(reason) => IpSample::Unavailable {
                reason: (*reason).to_owned(),
            },
        };
        let wall_synchronized = src.path_exists(Path::new(TIMESYNC_FLAG));
        let end = end.then(|| {
            let smaps = src
                .read_file(Path::new(SMAPS_ROLLUP))
                .map_err(|e| file_reason(&e));
            EndReadings {
                rss_bytes: smaps
                    .as_deref()
                    .map_err(|r| *r)
                    .and_then(|t| parse_smaps_bytes(t, "Rss:")),
                pss_bytes: smaps
                    .as_deref()
                    .map_err(|r| *r)
                    .and_then(|t| parse_smaps_bytes(t, "Pss:")),
                state_bytes: src.dir_apparent_size(Path::new(STATE_DIR)),
                log_bytes: src.dir_apparent_size(Path::new(LOG_DIR)),
            }
        });
        Self {
            monotonic_ms,
            wall_unix_ms,
            wall_synchronized,
            memory_current,
            memory_peak,
            cpu_usage_usec,
            io_wbytes,
            invocation,
            cgroup,
            ip,
            end,
        }
    }
}
