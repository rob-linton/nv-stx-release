//! WP-D0-04 task 9 (T4): the footprint report over a fake `FootprintSources`. Each field `Measured` from good inputs
//! with hand-computed values (the paired positive), and each `Unavailable` case of the plan's T4 table (a missing
//! file, a non-decimal value, a decreasing counter, a changed `InvocationID`, an unloaded or inactive slice, a bad
//! `ControlGroup`, IP accounting off), never 0 (SEAM-19 0.36 §3.23). These are unit tests of the builder; CT-DEP-06 itself is real-card and stays NoData.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use nv_stx_config::readiness::{FootprintState, RunningState};
use nv_stx_mgmt_api::footprint::Measured;
use nv_stx_package::PlatformFacts;
use nv_stx_types::ArtifactDigest;

use super::report::interval_seconds;
use super::sources::{
    Reading, control_group, decimal, parse_cgroup2_mount, parse_io_wbytes, parse_single,
    parse_smaps_bytes,
};
use super::{
    CoreArtifact, FootprintError, FootprintReport, FootprintSources, LOG_DIR, ReportContext,
    STATE_DIR, Sample, WallQuality, locate, report,
};

const CG: &str = "/nvstx.slice/nvstx-core.slice";
const DIR: &str = "/sys/fs/cgroup/nvstx.slice/nvstx-core.slice";
const MOUNTINFO_TEXT: &str = "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n\
                              24 22 0:21 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 \
                              rw,nsdelegate\n";
/// 2025-11-04T23:46:40.000Z and 30 s later.
const WALL_START: u64 = 1_762_300_000_000;
const WALL_END: u64 = 1_762_300_030_000;

/// A scripted source: the test sets each end's inputs; every call is logged in order.
struct Fake {
    files: RefCell<BTreeMap<PathBuf, Result<String, io::ErrorKind>>>,
    show: RefCell<Result<String, io::ErrorKind>>,
    dirs: RefCell<BTreeMap<PathBuf, Reading<u64>>>,
    mono: Cell<Option<u64>>,
    wall: Cell<Option<u64>>,
    synced: Cell<bool>,
    log: RefCell<Vec<String>>,
}

impl FootprintSources for Fake {
    fn read_file(&self, path: &Path) -> io::Result<String> {
        self.log
            .borrow_mut()
            .push(format!("read {}", path.display()));
        match self.files.borrow().get(path) {
            Some(Ok(t)) => Ok(t.clone()),
            Some(Err(k)) => Err(io::Error::from(*k)),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }
    fn systemctl_show(&self, unit: &str, props: &[&str]) -> io::Result<String> {
        self.log
            .borrow_mut()
            .push(format!("show {unit} {}", props.join(",")));
        self.show.borrow().clone().map_err(io::Error::from)
    }
    fn dir_apparent_size(&self, path: &Path) -> Reading<u64> {
        self.log
            .borrow_mut()
            .push(format!("walk {}", path.display()));
        self.dirs
            .borrow()
            .get(path)
            .copied()
            .unwrap_or(Err("missing"))
    }
    fn monotonic_ms(&self) -> Option<u64> {
        self.mono.get()
    }
    fn wall_unix_millis(&self) -> Option<u64> {
        self.wall.get()
    }
    fn path_exists(&self, _path: &Path) -> bool {
        self.synced.get()
    }
}

/// `systemctl show` text for the slice.
fn show(load: &str, inv: &str, ip: &str, c: [u64; 4], cg: &str) -> String {
    format!(
        "LoadState={load}\nInvocationID={inv}\nIPAccounting={ip}\nIPEgressPackets={}\nIPIngressPackets={}\n\
         IPEgressBytes={}\nIPIngressBytes={}\nControlGroup={cg}\n",
        c[0], c[1], c[2], c[3]
    )
}

fn io_stat(sda: u64, nvme: u64) -> String {
    format!(
        "8:0 rbytes=1 wbytes={sda} rios=1 wios=1 dbytes=0 dios=0\n259:0 rbytes=0 wbytes={nvme} rios=0 wios=2 \
         dbytes=0 dios=0\n"
    )
}

impl Fake {
    /// Good inputs for the interval's start.
    fn new() -> Self {
        let f = Self {
            files: RefCell::new(BTreeMap::new()),
            show: RefCell::new(Err(io::ErrorKind::NotFound)),
            dirs: RefCell::new(BTreeMap::new()),
            mono: Cell::new(Some(1_000)),
            wall: Cell::new(Some(WALL_START)),
            synced: Cell::new(true),
            log: RefCell::new(Vec::new()),
        };
        f.file("/proc/self/mountinfo", MOUNTINFO_TEXT);
        f.cg("memory.current", "1000\n");
        f.cg("memory.peak", "2000\n");
        f.cg(
            "cpu.stat",
            "usage_usec 5000000\nuser_usec 3000000\nsystem_usec 2000000\n",
        );
        f.cg("io.stat", &io_stat(4096, 100));
        f.set_show(&show("loaded", "abc", "yes", [10, 20, 1000, 2000], CG));
        f
    }

    /// No source at all: every file missing, systemctl failing, every walk missing. The clocks still read.
    fn empty() -> Self {
        let f = Self::new();
        f.files.borrow_mut().clear();
        *f.show.borrow_mut() = Err(io::ErrorKind::Other);
        f
    }

    fn file(&self, path: &str, text: &str) {
        self.files
            .borrow_mut()
            .insert(PathBuf::from(path), Ok(text.to_owned()));
    }
    fn cg(&self, name: &str, text: &str) {
        self.file(&format!("{DIR}/{name}"), text);
    }
    fn remove(&self, path: &str) {
        self.files.borrow_mut().remove(Path::new(path));
    }
    fn set_show(&self, text: &str) {
        *self.show.borrow_mut() = Ok(text.to_owned());
    }

    /// Good inputs for the interval's end.
    fn good_end(&self) {
        self.cg("memory.current", "52428800\n");
        self.cg("memory.peak", "60000000\n");
        self.cg(
            "cpu.stat",
            "usage_usec 5250000\nuser_usec 3100000\nsystem_usec 2150000\n",
        );
        self.cg("io.stat", &io_stat(8192, 300));
        self.set_show(&show("loaded", "abc", "yes", [13, 26, 1500, 2600], CG));
        self.file(
            "/proc/self/smaps_rollup",
            "00400000-7ffd0000 ---p 00000000 00:00 0 [rollup]\nRss:                2048 kB\n\
             Pss:                1500 kB\nPss_Anon:            900 kB\n",
        );
        self.dirs
            .borrow_mut()
            .insert(PathBuf::from(STATE_DIR), Ok(40_960));
        self.dirs
            .borrow_mut()
            .insert(PathBuf::from(LOG_DIR), Ok(8_192));
        self.mono.set(Some(31_000));
        self.wall.set(Some(WALL_END));
    }
}

fn ctx(state: RunningState) -> ReportContext {
    ReportContext::new(PlatformFacts::default(), state)
}

/// Locate and sample the start on `f` as it is, apply the good end inputs and then `between`, sample the end, build.
fn try_measure(f: &Fake, between: impl FnOnce(&Fake)) -> Result<FootprintReport, FootprintError> {
    let at = locate(f);
    let start = Sample::start(f, &at);
    f.good_end();
    between(f);
    let end = Sample::end(f, &at);
    report(&start, &end, &ctx(RunningState::EnabledEmpty))
}

fn measure(f: &Fake, between: impl FnOnce(&Fake)) -> FootprintReport {
    try_measure(f, between).unwrap()
}

/// A report from good fake inputs, as `every_sourced_field_is_measured_from_good_inputs` checks it (the three fields
/// with no source are still `Unavailable`), with `ctx` in place of the default context.
pub(super) fn good_report(ctx: &ReportContext) -> FootprintReport {
    let f = Fake::new();
    let at = locate(&f);
    let start = Sample::start(&f, &at);
    f.good_end();
    let end = Sample::end(&f, &at);
    report(&start, &end, ctx).unwrap()
}

/// A report with every source failing (as `a_report_with_every_source_failing_has_no_value_at_all`), and without the
/// time-sync flag, so `wall_quality` is `unknown`.
pub(super) fn failing_report(ctx: &ReportContext) -> FootprintReport {
    let f = Fake::empty();
    f.synced.set(false);
    let at = locate(&f);
    let start = Sample::start(&f, &at);
    f.mono.set(Some(31_000));
    f.wall.set(Some(WALL_END));
    let end = Sample::end(&f, &at);
    report(&start, &end, ctx).unwrap()
}

/// Every `Measured` field of the report, by its sketch name (destructured, so a new field fails to compile here).
pub(super) fn fields(r: &FootprintReport) -> Vec<(&'static str, &Measured<u64>)> {
    let FootprintReport {
        core_version: _,
        core_artifact: _,
        platform: _,
        state: _,
        interval: _,
        installed_delta_bytes,
        rss_bytes,
        pss_bytes,
        cgroup_memory_bytes,
        cgroup_memory_peak_bytes,
        cpu_usec,
        wakeups,
        write_bytes,
        network_bytes,
        ip_egress_packets,
        ip_ingress_packets,
        state_bytes,
        log_bytes,
        package_cache_bytes,
    } = r;
    vec![
        ("installed_delta_bytes", installed_delta_bytes),
        ("rss_bytes", rss_bytes),
        ("pss_bytes", pss_bytes),
        ("cgroup_memory_bytes", cgroup_memory_bytes),
        ("cgroup_memory_peak_bytes", cgroup_memory_peak_bytes),
        ("cpu_usec", cpu_usec),
        ("wakeups", wakeups),
        ("write_bytes", write_bytes),
        ("network_bytes", network_bytes),
        ("ip_egress_packets", ip_egress_packets),
        ("ip_ingress_packets", ip_ingress_packets),
        ("state_bytes", state_bytes),
        ("log_bytes", log_bytes),
        ("package_cache_bytes", package_cache_bytes),
    ]
}

fn value(m: &Measured<u64>) -> u64 {
    *m.value()
        .unwrap_or_else(|| panic!("expected Measured, got {m:?}"))
}

fn reason(m: &Measured<u64>) -> &str {
    m.reason()
        .unwrap_or_else(|| panic!("expected Unavailable, got {m:?}"))
}

/// The fields a host can measure today (the three with no source are always `Unavailable`).
const SOURCED: [&str; 11] = [
    "rss_bytes",
    "pss_bytes",
    "cgroup_memory_bytes",
    "cgroup_memory_peak_bytes",
    "cpu_usec",
    "write_bytes",
    "network_bytes",
    "ip_egress_packets",
    "ip_ingress_packets",
    "state_bytes",
    "log_bytes",
];

#[test]
fn every_sourced_field_is_measured_from_good_inputs() {
    let f = Fake::new();
    let r = measure(&f, |_| {});
    // Hand-computed from the scripted inputs.
    assert_eq!(value(&r.cgroup_memory_bytes), 52_428_800);
    assert_eq!(value(&r.cgroup_memory_peak_bytes), 60_000_000);
    assert_eq!(value(&r.cpu_usec), 250_000); // 5_250_000 - 5_000_000
    assert_eq!(value(&r.write_bytes), 4_296); // (8192 + 300) - (4096 + 100)
    assert_eq!(value(&r.network_bytes), 1_100); // (1500 - 1000) + (2600 - 2000)
    assert_eq!(value(&r.ip_egress_packets), 3);
    assert_eq!(value(&r.ip_ingress_packets), 6);
    assert_eq!(value(&r.rss_bytes), 2_097_152); // 2048 kB
    assert_eq!(value(&r.pss_bytes), 1_536_000); // 1500 kB
    assert_eq!(value(&r.state_bytes), 40_960);
    assert_eq!(value(&r.log_bytes), 8_192);
    for (name, m) in fields(&r) {
        if SOURCED.contains(&name) {
            let Measured::Measured {
                interval_s,
                method,
                as_of,
                ..
            } = m
            else {
                panic!("{name}: {m:?}");
            };
            assert_eq!(*interval_s, 30, "{name}");
            assert_eq!(as_of.as_str(), "2025-11-04T23:47:10.000Z", "{name}");
            assert!(!method.is_empty(), "{name}");
        }
    }
    // The fields with no source yet.
    assert_eq!(reason(&r.wakeups), "method-not-qualified");
    assert_eq!(reason(&r.installed_delta_bytes), "no-install-record");
    assert_eq!(reason(&r.package_cache_bytes), "no-install-record");
    // The methods name their sources.
    let method = |m: &Measured<u64>| match m {
        Measured::Measured { method, .. } => method.clone(),
        Measured::Unavailable { .. } => String::new(),
    };
    assert_eq!(
        method(&r.cgroup_memory_bytes),
        "cgroup:nvstx-core.slice/memory.current at the interval end"
    );
    assert!(method(&r.cgroup_memory_peak_bytes).contains("memory.peak (since slice start)"));
    assert!(method(&r.cpu_usec).contains("systemctl show child"));
    // The non-measured fields.
    assert_eq!(r.core_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(
        r.core_artifact,
        CoreArtifact::Unavailable {
            reason: "no-install-record".into()
        }
    );
    assert_eq!(r.platform, PlatformFacts::default());
    assert_eq!(r.state, FootprintState::EnabledEmpty);
    assert_eq!(r.interval.start_monotonic_ms, 1_000);
    assert_eq!(r.interval.end_monotonic_ms, 31_000);
    assert_eq!(r.interval.start_wall.as_str(), "2025-11-04T23:46:40.000Z");
    assert_eq!(r.interval.end_wall.as_str(), "2025-11-04T23:47:10.000Z");
    assert_eq!(r.interval.wall_quality, WallQuality::Synchronized);
}

#[test]
fn each_end_reads_the_cgroup_files_before_its_one_systemctl_call() {
    let f = Fake::new();
    measure(&f, |_| {});
    let log = f.log.borrow();
    let shows: Vec<usize> = (0..log.len())
        .filter(|i| log[*i].starts_with("show "))
        .collect();
    // locate, then one per end.
    assert_eq!(shows.len(), 3, "{log:#?}");
    assert_eq!(
        log[shows[0]],
        "show nvstx-core.slice LoadState,ControlGroup"
    );
    let props = "LoadState,InvocationID,IPAccounting,IPEgressPackets,IPIngressPackets,IPEgressBytes,\
                 IPIngressBytes,ControlGroup";
    for at in &shows[1..] {
        assert_eq!(log[*at], format!("show nvstx-core.slice {props}"));
    }
    for (end, at) in shows[1..].iter().enumerate() {
        let before = &log[shows[end]..*at];
        for name in ["memory.current", "memory.peak", "cpu.stat", "io.stat"] {
            assert!(
                before.contains(&format!("read {DIR}/{name}")),
                "{name} not read before the systemctl call of end {end}: {log:#?}"
            );
        }
    }
    // The point readings come after the end's systemctl call.
    let smaps = log.iter().position(|l| l == "read /proc/self/smaps_rollup");
    assert!(smaps.is_some_and(|i| i > shows[2]), "{log:#?}");
}

#[test]
fn a_missing_file_is_unavailable_never_zero() {
    let f = Fake::new();
    let r = measure(&f, |f| {
        f.remove(&format!("{DIR}/memory.current"));
        f.remove(&format!("{DIR}/memory.peak"));
        f.remove(&format!("{DIR}/cpu.stat"));
        f.remove(&format!("{DIR}/io.stat"));
        f.remove("/proc/self/smaps_rollup");
    });
    for m in [
        &r.cgroup_memory_bytes,
        &r.cgroup_memory_peak_bytes,
        &r.cpu_usec,
        &r.write_bytes,
        &r.rss_bytes,
        &r.pss_bytes,
    ] {
        assert_eq!(reason(m), "missing");
    }
    // Paired positive: the other sources still read.
    assert_eq!(value(&r.network_bytes), 1_100);
    assert_eq!(value(&r.state_bytes), 40_960);
}

#[test]
fn a_non_decimal_value_is_unavailable() {
    let f = Fake::new();
    let r = measure(&f, |f| {
        f.cg("memory.current", "12x\n");
        f.cg("memory.peak", "max\n");
        f.cg("cpu.stat", "usage_usec -5\n");
        f.cg("io.stat", "8:0 rbytes=1 wbytes=0x10 rios=1\n");
        f.file("/proc/self/smaps_rollup", "Rss: 12 MB\nPss: 1e3 kB\n");
        f.set_show(
            &show("loaded", "abc", "yes", [13, 26, 1500, 2600], CG)
                .replace("IPEgressBytes=1500", "IPEgressBytes=[not set]"),
        );
    });
    assert_eq!(reason(&r.cgroup_memory_bytes), "not-decimal");
    assert_eq!(reason(&r.cgroup_memory_peak_bytes), "not-decimal");
    assert_eq!(reason(&r.cpu_usec), "not-decimal");
    assert_eq!(reason(&r.write_bytes), "not-decimal");
    assert_eq!(reason(&r.rss_bytes), "unparsable");
    assert_eq!(reason(&r.pss_bytes), "not-decimal");
    for m in [
        &r.network_bytes,
        &r.ip_egress_packets,
        &r.ip_ingress_packets,
    ] {
        assert_eq!(reason(m), "unreadable");
    }
}

#[test]
fn a_decreasing_counter_is_unavailable() {
    let f = Fake::new();
    let r = measure(&f, |f| {
        f.cg("cpu.stat", "usage_usec 4999999\n");
        f.cg("io.stat", &io_stat(4096, 99));
        f.set_show(&show("loaded", "abc", "yes", [13, 26, 999, 2600], CG));
    });
    assert_eq!(reason(&r.cpu_usec), "counter-decreased");
    assert_eq!(reason(&r.write_bytes), "counter-decreased");
    for m in [
        &r.network_bytes,
        &r.ip_egress_packets,
        &r.ip_ingress_packets,
    ] {
        assert_eq!(reason(m), "counter-decreased");
    }
    // Paired positive: the point readings are unaffected.
    assert_eq!(value(&r.cgroup_memory_bytes), 52_428_800);
}

#[test]
fn a_changed_invocation_id_makes_every_delta_restarted() {
    let f = Fake::new();
    let r = measure(&f, |f| {
        f.set_show(&show("loaded", "def", "yes", [13, 26, 1500, 2600], CG));
    });
    for m in [
        &r.cpu_usec,
        &r.write_bytes,
        &r.network_bytes,
        &r.ip_egress_packets,
        &r.ip_ingress_packets,
    ] {
        assert_eq!(reason(m), "restarted");
    }
    // A point reading at the end still stands.
    assert_eq!(value(&r.cgroup_memory_bytes), 52_428_800);
    assert_eq!(value(&r.rss_bytes), 2_097_152);
}

#[test]
fn an_unloaded_slice_is_unavailable() {
    // Unloaded at the end.
    let f = Fake::new();
    let r = measure(&f, |f| {
        f.set_show("LoadState=not-found\nInvocationID=\nIPAccounting=no\nControlGroup=\n");
    });
    for m in [
        &r.cgroup_memory_bytes,
        &r.cgroup_memory_peak_bytes,
        &r.cpu_usec,
        &r.write_bytes,
        &r.network_bytes,
        &r.ip_egress_packets,
        &r.ip_ingress_packets,
    ] {
        assert_eq!(reason(m), "slice-not-loaded");
    }
    assert_eq!(value(&r.rss_bytes), 2_097_152);

    // Unloaded from the start: nothing under the cgroup mount is read at all.
    let f = Fake::new();
    f.set_show("LoadState=not-found\nInvocationID=\nIPAccounting=no\nControlGroup=\n");
    let at = locate(&f);
    let start = Sample::start(&f, &at);
    assert_eq!(start.memory_current, Err("slice-not-loaded"));
    assert!(
        !f.log
            .borrow()
            .iter()
            .any(|l| l.starts_with("read /sys/fs/cgroup"))
    );
}

#[test]
fn an_empty_relative_or_dotdot_control_group_is_unavailable() {
    for (cg, want) in [
        ("", "slice-inactive"),
        ("nvstx.slice/nvstx-core.slice", "bad-control-group"),
        ("/nvstx.slice/../../etc", "bad-control-group"),
        ("/nvstx.slice/./nvstx-core.slice", "bad-control-group"),
        ("/nvstx.slice//nvstx-core.slice", "bad-control-group"),
        ("/", "bad-control-group"),
    ] {
        assert_eq!(control_group(&[("ControlGroup", cg)]), Err(want), "{cg:?}");
        let f = Fake::new();
        f.set_show(&show("loaded", "abc", "yes", [10, 20, 1000, 2000], cg));
        let r = measure(&f, |f| {
            f.set_show(&show("loaded", "abc", "yes", [13, 26, 1500, 2600], cg));
        });
        for m in [
            &r.cgroup_memory_bytes,
            &r.cgroup_memory_peak_bytes,
            &r.cpu_usec,
            &r.write_bytes,
        ] {
            assert_eq!(reason(m), want, "{cg:?}");
        }
        assert!(
            !f.log
                .borrow()
                .iter()
                .any(|l| l.starts_with("read /sys/fs/cgroup")),
            "{cg:?}: a cgroup file was read"
        );
        // The IP counters do not depend on the cgroup directory.
        assert_eq!(value(&r.network_bytes), 1_100, "{cg:?}");
    }
    // Paired positive: the real form is accepted.
    assert_eq!(control_group(&[("ControlGroup", CG)]), Ok(CG.to_owned()));
}

#[test]
fn a_moved_control_group_is_unavailable() {
    let f = Fake::new();
    let r = measure(&f, |f| {
        f.set_show(&show(
            "loaded",
            "abc",
            "yes",
            [13, 26, 1500, 2600],
            "/other.slice",
        ));
    });
    assert_eq!(reason(&r.cgroup_memory_bytes), "cgroup-moved");
    assert_eq!(reason(&r.cpu_usec), "cgroup-moved");
    // Paired positive (check-your-work A8): the IP window does not depend on the cgroup directory, so it stays
    // measured; the agent-own fields do too.
    assert!(r.network_bytes.is_measured(), "{:?}", r.network_bytes);
    assert!(r.ip_egress_packets.is_measured());
    assert!(r.rss_bytes.is_measured());
}

#[test]
fn ip_accounting_off_blanks_only_the_network_fields() {
    let f = Fake::new();
    f.set_show(&show("loaded", "abc", "no", [10, 20, 1000, 2000], CG));
    let r = measure(&f, |f| {
        f.set_show(&show("loaded", "abc", "no", [13, 26, 1500, 2600], CG));
    });
    for m in [
        &r.network_bytes,
        &r.ip_egress_packets,
        &r.ip_ingress_packets,
    ] {
        assert_eq!(reason(m), "ip-accounting-off");
    }
    assert_eq!(value(&r.cpu_usec), 250_000);
    assert_eq!(value(&r.write_bytes), 4_296);
    assert_eq!(value(&r.cgroup_memory_bytes), 52_428_800);
}

#[test]
fn a_report_with_every_source_failing_has_no_value_at_all() {
    let f = Fake::empty();
    let at = locate(&f);
    let start = Sample::start(&f, &at);
    f.mono.set(Some(31_000));
    f.wall.set(Some(WALL_END));
    let end = Sample::end(&f, &at);
    let r = report(&start, &end, &ctx(RunningState::EnabledEmpty)).unwrap();
    let all = fields(&r);
    assert_eq!(all.len(), 14);
    for (name, m) in all {
        assert!(m.value().is_none(), "{name} has a value: {m:?}");
        assert!(!reason(m).is_empty(), "{name}");
    }
    assert_eq!(reason(&r.cgroup_memory_bytes), "systemctl-failed");
    assert_eq!(reason(&r.network_bytes), "systemctl-failed");
    assert_eq!(reason(&r.rss_bytes), "missing");
    assert_eq!(reason(&r.state_bytes), "missing");
}

#[test]
fn io_stat_with_no_device_line_is_a_true_zero_and_a_bad_line_is_unavailable() {
    let f = Fake::new();
    f.cg("io.stat", "");
    let r = measure(&f, |f| f.cg("io.stat", ""));
    assert_eq!(value(&r.write_bytes), 0);

    for bad in [
        "garbage\n",
        "8:0 rbytes=1 rios=1\n",
        "8 wbytes=1\n",
        "8:x wbytes=1\n",
        "8:0 wbytes=1 wbytes=2\n",
        "8:0 wbytes=1 junk\n",
    ] {
        assert_eq!(parse_io_wbytes(bad), Err("unparsable"), "{bad:?}");
        let f = Fake::new();
        let r = measure(&f, |f| {
            f.cg("io.stat", &format!("{}{bad}", io_stat(8192, 300)))
        });
        assert_eq!(reason(&r.write_bytes), "unparsable", "{bad:?}");
    }
    assert_eq!(parse_io_wbytes("8:0 wbytes=-1\n"), Err("not-decimal"));
    assert_eq!(
        parse_io_wbytes("8:0 wbytes=18446744073709551615\n8:1 wbytes=1\n"),
        Err("overflow")
    );
    assert_eq!(parse_io_wbytes("8:0 wbytes=5\n8:16 wbytes=7\n"), Ok(12));
}

#[test]
fn an_unreadable_tree_is_unavailable() {
    let f = Fake::new();
    let r = measure(&f, |f| {
        f.dirs
            .borrow_mut()
            .insert(PathBuf::from(STATE_DIR), Err("unreadable"));
    });
    assert_eq!(reason(&r.state_bytes), "unreadable");
    assert_eq!(value(&r.log_bytes), 8_192);
}

#[test]
fn the_running_state_maps_to_its_footprint_state() {
    for (running, want) in [
        (RunningState::EnabledEmpty, FootprintState::EnabledEmpty),
        (
            RunningState::ActiveManagement,
            FootprintState::ActiveManagement,
        ),
        (
            RunningState::EnrolledMaintenance,
            FootprintState::EnrolledMaintenance,
        ),
    ] {
        let f = Fake::new();
        let at = locate(&f);
        let start = Sample::start(&f, &at);
        f.good_end();
        let end = Sample::end(&f, &at);
        let r = report(&start, &end, &ctx(running)).unwrap();
        assert_eq!(r.state, want);
    }
}

#[test]
fn a_known_core_artifact_is_carried() {
    let f = Fake::new();
    let at = locate(&f);
    let start = Sample::start(&f, &at);
    f.good_end();
    let end = Sample::end(&f, &at);
    let mut c = ctx(RunningState::ActiveManagement);
    c.core_artifact = CoreArtifact::Known {
        digest: ArtifactDigest([7; 32]),
    };
    let r = report(&start, &end, &c).unwrap();
    assert_eq!(r.core_artifact, c.core_artifact);
}

#[test]
fn wall_quality_is_synchronized_only_with_the_flag_at_both_ends() {
    for (at_start, at_end, want) in [
        (true, true, WallQuality::Synchronized),
        (true, false, WallQuality::Unknown),
        (false, true, WallQuality::Unknown),
        (false, false, WallQuality::Unknown),
    ] {
        let f = Fake::new();
        f.synced.set(at_start);
        let r = measure(&f, |f| f.synced.set(at_end));
        assert_eq!(r.interval.wall_quality, want, "{at_start} {at_end}");
    }
}

#[test]
fn interval_s_rounds_up_with_a_minimum_of_one() {
    assert_eq!(interval_seconds(0, 0), Ok(1));
    assert_eq!(interval_seconds(0, 999), Ok(1));
    assert_eq!(interval_seconds(0, 1_000), Ok(1));
    assert_eq!(interval_seconds(0, 1_001), Ok(2));
    assert_eq!(interval_seconds(500, 30_500), Ok(30));
    assert_eq!(
        interval_seconds(10, 9),
        Err(FootprintError::IntervalBackwards)
    );
    assert_eq!(
        interval_seconds(0, u64::MAX),
        Err(FootprintError::IntervalTooLong)
    );
    assert_eq!(
        interval_seconds(0, 5_000_000_000_000),
        Err(FootprintError::IntervalTooLong)
    );
    // A zero-length window still reports interval_s 1.
    let f = Fake::new();
    let r = measure(&f, |f| f.mono.set(Some(1_000)));
    let Measured::Measured { interval_s, .. } = &r.cpu_usec else {
        panic!("{:?}", r.cpu_usec);
    };
    assert_eq!(*interval_s, 1);
}

/// A change to the fake's end inputs.
type Breaks = fn(&Fake);

#[test]
fn no_report_without_both_clocks() {
    let cases: [(Breaks, FootprintError); 4] = [
        (|f| f.mono.set(None), FootprintError::MonotonicClock),
        (|f| f.mono.set(Some(500)), FootprintError::IntervalBackwards),
        (|f| f.wall.set(None), FootprintError::WallClock),
        (
            |f| f.wall.set(Some(nv_stx_mgmt_api::meta::MAX_UNIX_MILLIS + 1)),
            FootprintError::WallClock,
        ),
    ];
    for (breaks, want) in cases {
        let f = Fake::new();
        assert_eq!(try_measure(&f, breaks), Err(want));
        assert!(!want.to_string().is_empty());
    }
}

#[test]
fn smaps_rollup_kb_become_bytes() {
    assert_eq!(parse_smaps_bytes("Rss:   2048 kB\n", "Rss:"), Ok(2_097_152));
    assert_eq!(parse_smaps_bytes("Rss:   0 kB\n", "Rss:"), Ok(0));
    assert_eq!(
        parse_smaps_bytes("Rss:   2048\n", "Rss:"),
        Err("unparsable")
    );
    assert_eq!(
        parse_smaps_bytes("Rss:   2048 kB x\n", "Rss:"),
        Err("unparsable")
    );
    assert_eq!(
        parse_smaps_bytes("Rss: 1 kB\nRss: 1 kB\n", "Rss:"),
        Err("unparsable")
    );
    assert_eq!(parse_smaps_bytes("Pss: 1 kB\n", "Rss:"), Err("key-missing"));
    // 2^54 kB is 2^64 bytes.
    assert_eq!(
        parse_smaps_bytes("Rss: 18014398509481984 kB\n", "Rss:"),
        Err("overflow")
    );
}

#[test]
fn single_value_files_and_decimals() {
    assert_eq!(parse_single("52428800\n"), Ok(52_428_800));
    assert_eq!(parse_single("7"), Ok(7));
    for bad in [
        "",
        "\n",
        "max\n",
        "-1\n",
        "+1\n",
        " 1\n",
        "1 \n",
        "18446744073709551616\n",
    ] {
        assert_eq!(parse_single(bad), Err("not-decimal"), "{bad:?}");
    }
    assert_eq!(decimal("0"), Ok(0));
    assert_eq!(decimal("18446744073709551615"), Ok(u64::MAX));
}

#[test]
fn the_cgroup2_mount_comes_from_mountinfo() {
    assert_eq!(
        parse_cgroup2_mount(MOUNTINFO_TEXT),
        Ok(PathBuf::from("/sys/fs/cgroup"))
    );
    // An escaped mount point.
    let escaped = "30 1 0:26 / /mnt/cg\\040two rw - cgroup2 cgroup2 rw\n";
    assert_eq!(
        parse_cgroup2_mount(escaped),
        Ok(PathBuf::from("/mnt/cg two"))
    );
    // A cgroup2 mount of a sub-hierarchy only (a namespace's view) is not the root.
    let sub = "30 1 0:26 /user.slice /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n";
    assert_eq!(parse_cgroup2_mount(sub), Err("cgroup2-not-root"));
    // The first root mount wins over a later one and skips a sub-hierarchy mount before it.
    let both = format!("{sub}{MOUNTINFO_TEXT}30 1 0:26 / /elsewhere rw - cgroup2 cgroup2 rw\n");
    assert_eq!(
        parse_cgroup2_mount(&both),
        Ok(PathBuf::from("/sys/fs/cgroup"))
    );
    assert_eq!(
        parse_cgroup2_mount("22 1 259:2 / / rw - ext4 /dev/x rw\n"),
        Err("no-cgroup2-mount")
    );
    assert_eq!(
        parse_cgroup2_mount("30 1 0:26 / /mnt/cg\\04 rw - cgroup2 cgroup2 rw\n"),
        Err("unparsable")
    );
}
