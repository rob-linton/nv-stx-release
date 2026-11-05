//! WP-D0-04 task 9 (T4): `HostSources` on the host. The tree walk over a planted symlink loop and a link out of the
//! tree (each link counts its own size, never its target), an unreadable entry (unavailable, never a partial sum), and
//! a smoke run that prints which fields came out `Measured` and which `Unavailable`. The smoke run asserts only that
//! each source parses where its file exists; it asserts nothing else about the host.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)] // test module; SEAM-01 §3.11

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use nv_stx_config::readiness::RunningState;
use nv_stx_mgmt_api::footprint::Measured;
use nv_stx_package::PlatformFacts;

use super::host::apparent_size;
use super::sources::{
    Reading, parse_cgroup2_mount, parse_cpu_usage_usec, parse_io_wbytes, parse_single,
};
use super::tests::fields;
use super::{
    FootprintSources, HostSources, MOUNTINFO, ReportContext, SMAPS_ROLLUP, Sample, locate, report,
};

/// A fresh, empty directory under the temp dir, unique per call.
fn scratch(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-footprint-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn link_len(p: &Path) -> u64 {
    fs::symlink_metadata(p).unwrap().len()
}

#[test]
fn the_walk_counts_each_link_never_its_target() {
    let base = scratch("walk");
    let outside = base.join("outside.bin");
    fs::write(&outside, vec![0u8; 1 << 20]).unwrap();
    let root = base.join("tree");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("a.bin"), [1u8; 10]).unwrap();
    symlink("..", root.join("sub/loop")).unwrap(); // a loop back to the root
    symlink(&outside, root.join("out")).unwrap(); // a link out of the tree, to 1 MiB

    let entries = [
        root.clone(),
        root.join("a.bin"),
        root.join("sub"),
        root.join("sub/loop"),
        root.join("out"),
    ];
    let want: u64 = entries.iter().map(|p| link_len(p)).sum();
    // The links count their own size: the target path's length.
    assert_eq!(link_len(&root.join("sub/loop")), 2);
    assert_eq!(
        link_len(&root.join("out")),
        u64::try_from(outside.as_os_str().len()).unwrap()
    );
    assert_eq!(HostSources.dir_apparent_size(&root), Ok(want));
    assert!(want < 1 << 20, "the 1 MiB target must not be counted");
    // A link as the root is its own size, not followed.
    assert_eq!(
        apparent_size(&root.join("out")),
        Ok(link_len(&root.join("out")))
    );
    assert_eq!(apparent_size(&base.join("absent")), Err("missing"));
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn an_unreadable_entry_makes_the_walk_unavailable() {
    let base = scratch("locked");
    let locked = base.join("locked");
    fs::create_dir_all(&locked).unwrap();
    fs::write(locked.join("f"), [0u8; 3]).unwrap();
    // Paired positive: readable, the walk counts it.
    assert!(HostSources.dir_apparent_size(&base).is_ok());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = fs::read_dir(&locked).is_ok();
    let got = HostSources.dir_apparent_size(&base);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(&base).unwrap();
    assert!(
        !readable_anyway,
        "harness: a mode-000 directory is still readable (running with CAP_DAC_READ_SEARCH?); NO DATA"
    );
    assert_eq!(got, Err("unreadable"));
}

fn describe(m: &Measured<u64>) -> String {
    match m {
        Measured::Measured { value, method, .. } => format!("Measured {value} ({method})"),
        Measured::Unavailable { reason } => format!("Unavailable ({reason})"),
    }
}

/// The host smoke run. Its harness-health lines come first: `/sys/fs/cgroup/cgroup.controllers` (a cgroup2 host) and
/// this process's own `/proc/self/cgroup` line. If either is missing the run is NO DATA for the cgroup parsers.
#[test]
fn host_smoke_parses_what_exists() {
    let controllers = Path::new("/sys/fs/cgroup/cgroup.controllers");
    println!(
        "smoke: harness /sys/fs/cgroup/cgroup.controllers exists={}",
        controllers.exists()
    );
    let own = fs::read_to_string("/proc/self/cgroup");
    println!("smoke: harness /proc/self/cgroup = {own:?}");

    let h = HostSources;
    let at = locate(&h);
    let start = Sample::start(&h, &at);
    std::thread::sleep(Duration::from_millis(20));
    let end = Sample::end(&h, &at);
    let r = report(
        &start,
        &end,
        &ReportContext::new(PlatformFacts::default(), RunningState::EnabledEmpty),
    )
    .unwrap();
    println!(
        "smoke: interval {} ms .. {} ms, wall {} .. {}, wall_quality {:?}",
        r.interval.start_monotonic_ms,
        r.interval.end_monotonic_ms,
        r.interval.start_wall.as_str(),
        r.interval.end_wall.as_str(),
        r.interval.wall_quality
    );
    for (name, m) in fields(&r) {
        println!("smoke: field {name}: {}", describe(m));
    }
    // smaps_rollup parses where it exists.
    if Path::new(SMAPS_ROLLUP).exists() {
        assert!(r.rss_bytes.is_measured(), "{:?}", r.rss_bytes);
        assert!(r.pss_bytes.is_measured(), "{:?}", r.pss_bytes);
        assert!(r.rss_bytes.value().is_some_and(|v| *v > 0));
    } else {
        println!("smoke: {SMAPS_ROLLUP} absent: rss/pss NO DATA");
    }

    // The same parsers over this process's own cgroup, where each file exists.
    let own_path = own.ok().and_then(|t| {
        t.lines()
            .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
    });
    let mount = h
        .read_file(Path::new(MOUNTINFO))
        .map_err(|_| "unreadable")
        .and_then(|t| parse_cgroup2_mount(&t));
    println!("smoke: cgroup2 mount {mount:?}, own cgroup {own_path:?}");
    let (Some(own_path), Ok(mount)) = (own_path, mount) else {
        println!("smoke: no cgroup2 mount or own cgroup line: the cgroup parsers are NO DATA here");
        return;
    };
    let dir = mount.join(own_path.trim_start_matches('/'));
    type Parser = fn(&str) -> Reading<u64>;
    let parsers: [(&str, Parser); 4] = [
        ("memory.current", parse_single),
        ("memory.peak", parse_single),
        ("cpu.stat", parse_cpu_usage_usec),
        ("io.stat", parse_io_wbytes),
    ];
    for (file, parse) in parsers {
        match h.read_file(&dir.join(file)) {
            Ok(text) => {
                let v = parse(&text);
                println!("smoke: own cgroup {file}: {v:?}");
                assert!(v.is_ok(), "{file} exists but does not parse: {text:?}");
            }
            Err(e) => println!("smoke: own cgroup {file}: Unavailable ({e})"),
        }
    }
}
