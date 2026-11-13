//! WP-D0-04 task 2: each probe over fixture files under a temp root, the string forms the fsp01 BOM records, the
//! test-only card-facts file of the sealed `bed-probe-root` feature (its DENY half: the same root without the
//! injection bit), and the snapshot's all-missing-named refusal (fail closed, never a default, never an empty fact).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_config::bom::{BomExpectation, Dimension, Mismatch};
use nv_stx_config::bootstrap::PresetRef;
use nv_stx_package::DeploymentProfile;

use super::{EX_UNAVAILABLE, StartupError};

use super::facts::ProbeSnapshot;
use super::probe::{
    CpuArch, MissingFacts, PlatformProber, ProbeError, normalise_cpu_features, snapshot_for,
};

/// The card (`bluefield`) snapshot these tests pin, in every build: with `--all-features` the `generic` feature makes
/// the agent's own `snapshot` the host one, which has its own tests below.
fn snapshot(p: &PlatformProber) -> Result<ProbeSnapshot, MissingFacts> {
    snapshot_for(p, DeploymentProfile::Bluefield)
}

/// A fresh, empty temp root, unique per call.
fn root(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-probe-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn put(root: &Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

fn multiarch_systemd() -> String {
    format!("usr/lib/{}-linux-gnu/systemd", std::env::consts::ARCH)
}

fn injected(r: &Path) -> PlatformProber {
    PlatformProber::bed_probe_root(r)
}

/// The fsp01 card's OS-level files (values from the r2 and r3 BOMs, which agree on them; layout of Ubuntu 24.04).
fn fsp01_like(root: &Path) {
    put(root, "proc/sys/kernel/osrelease", b"6.8.0-1030-bluefield\n");
    put(
        root,
        "etc/os-release",
        b"PRETTY_NAME=\"Ubuntu 24.04.4 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n\
          VERSION=\"24.04.4 LTS (Noble Numbat)\"\nID=ubuntu\nID_LIKE=debian\n",
    );
    put(
        root,
        "proc/mounts",
        b"sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n\
          cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate 0 0\n",
    );
    put(
        root,
        "proc/self/maps",
        b"aaaa0000-aaaa1000 r-xp 00000000 103:02 1 /usr/lib/aarch64-linux-gnu/libc.so.6\n\
          aaaa1000-aaaa2000 r--p 00001000 103:02 1 /usr/lib/aarch64-linux-gnu/libc.so.6\n\
          ffff0000-ffff1000 rw-p 00000000 00:00 0 [stack]\n",
    );
    let mut libc = vec![0u8; 4096];
    libc.extend_from_slice(
        b"GNU C Library (Ubuntu GLIBC 2.39-0ubuntu8.4) stable release version 2.39.\n",
    );
    libc.extend_from_slice(&[0u8; 64]);
    put(root, "usr/lib/aarch64-linux-gnu/libc.so.6", &libc);
    put(
        root,
        &format!("{}/libsystemd-shared-255.so", multiarch_systemd()),
        b"",
    );
    put(
        root,
        &format!("{}/systemd-executor", multiarch_systemd()),
        b"",
    );
}

/// The r3 BOM's card facts in the test-only card-facts grammar (values from the BOM, read by [`oracle`]).
fn card_facts_text(b: &oracle::Bom) -> String {
    format!(
        "part_number={}\npsid={}\ngeneration={}\nexecution_mode={}\nfirmware={}\nbsp={}\ndoca={}\n",
        b.part_number, b.psid, b.generation, b.execution_mode, b.firmware, b.bsp, b.doca
    )
}

/// The BOM strings the probes must reproduce, read from the committed r3 record (r2 with the part number in the DMI
/// form the probe reads; every other string is r2's) by plain text search (independent of
/// both the probes and nv-stx-config's parser).
mod oracle {
    pub(super) struct Bom {
        pub(super) kernel: String,
        pub(super) glibc: String,
        pub(super) systemd: String,
        pub(super) cgroup_mode: String,
        pub(super) bfb: String,
        pub(super) part_number: String,
        pub(super) psid: String,
        pub(super) generation: String,
        pub(super) execution_mode: String,
        pub(super) firmware: String,
        pub(super) bsp: String,
        pub(super) doca: String,
    }
    pub(super) fn read() -> Bom {
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../evidence/bom/bf3-b3220-fsp01-dev-r3/bom.json.raw"),
        )
        .unwrap_or_else(|e| panic!("harness: the fsp01 r3 BOM is not readable (NO DATA): {e}"));
        let field = |key: &str| -> String {
            let needle = format!("\"{key}\": \"");
            let at = text
                .find(&needle)
                .unwrap_or_else(|| panic!("harness: `{key}` not in the BOM (NO DATA)"))
                + needle.len();
            text[at..text[at..].find('"').unwrap() + at].to_owned()
        };
        Bom {
            kernel: field("kernel"),
            glibc: field("glibc"),
            systemd: field("systemd"),
            cgroup_mode: field("cgroup_mode"),
            bfb: field("bfb"),
            part_number: field("part_number"),
            psid: field("psid"),
            generation: field("generation"),
            execution_mode: field("execution_mode"),
            firmware: field("firmware"),
            bsp: field("bsp"),
            // the first `"release"` in the record is `doca.release`
            doca: field("release"),
        }
    }
}

#[test]
fn each_probe_reads_the_fsp01_bom_form_under_the_injected_root() {
    let r = root("ok");
    fsp01_like(&r);
    let p = injected(&r);
    // the oracle is the r3 BOM's recorded strings (bom.json.raw), never the probe code
    let bom = oracle::read();
    assert_eq!(p.kernel().unwrap(), bom.kernel);
    assert_eq!(bom.kernel, "6.8.0-1030-bluefield", "harness: r3 BOM kernel");
    assert_eq!(p.glibc().unwrap(), bom.glibc);
    assert_eq!(p.systemd().unwrap(), bom.systemd);
    assert_eq!(p.cgroup_mode().unwrap(), bom.cgroup_mode);
    // the `PlatformFacts.os` form `<ID>-<VERSION_ID>`: the BFB name records the distribution as `_ubuntu-24.04_`
    // (nv-stx's B3 ruling: the oracle is the BOM's `os.bfb`, never the probe's output)
    let bfb_os = bom
        .bfb
        .split('_')
        .find(|part| part.starts_with("ubuntu-"))
        .unwrap_or_else(|| panic!("harness: no `_ubuntu-<v>_` in `{}` (NO DATA)", bom.bfb))
        .to_owned();
    assert_eq!(p.os().unwrap(), bfb_os);
    assert_eq!(
        p.triple().unwrap(),
        format!("{}-unknown-linux-gnu", std::env::consts::ARCH)
    );
    let _ = std::fs::remove_dir_all(r);
}

/// nv-stx's A4 ruling: only `cgroup2` maps (to `stat -fc %T`'s `cgroup2fs`); every other type passes through verbatim
/// (and so mismatches the BOM, 69), never Unreadable and never guessed into a name.
#[test]
fn the_cgroup_mount_type_maps_only_cgroup2_and_passes_others_through() {
    for (fstype, name) in [
        ("cgroup2", "cgroup2fs"),
        ("tmpfs", "tmpfs"),
        ("cgroup", "cgroup"),
        ("overlay", "overlay"),
    ] {
        let r = root("cg");
        put(
            &r,
            "proc/mounts",
            format!("x /sys/fs/cgroup {fstype} rw 0 0\n").as_bytes(),
        );
        assert_eq!(injected(&r).cgroup_mode().unwrap(), name, "{fstype}");
        let _ = std::fs::remove_dir_all(r);
    }
    let r = root("cg2");
    // two different types at the cgroup root: none is picked
    put(
        &r,
        "proc/mounts",
        b"x /sys/fs/cgroup tmpfs rw 0 0\nx /sys/fs/cgroup cgroup2 rw 0 0\n",
    );
    assert_eq!(injected(&r).cgroup_mode(), Err(ProbeError::Ambiguous));
    // a mount below the cgroup root is not the root
    put(
        &r,
        "proc/mounts",
        b"x /sys/fs/cgroup/unified cgroup2 rw 0 0\n",
    );
    assert_eq!(injected(&r).cgroup_mode(), Err(ProbeError::Absent));
    // no entry
    put(&r, "proc/mounts", b"x /sys sysfs rw 0 0\n");
    assert_eq!(injected(&r).cgroup_mode(), Err(ProbeError::Absent));
    let _ = std::fs::remove_dir_all(r);
}

#[test]
fn glibc_needs_exactly_one_executable_libc_and_one_release_banner() {
    let r = root("glibc");
    fsp01_like(&r);
    // two different libc.so.6 mapped executable: ambiguous
    put(
        &r,
        "proc/self/maps",
        b"a-b r-xp 0 0:0 1 /usr/lib/aarch64-linux-gnu/libc.so.6\na-b r-xp 0 0:0 1 /opt/x/libc.so.6\n",
    );
    assert_eq!(injected(&r).glibc(), Err(ProbeError::Ambiguous));
    // a second libc mapped only readable is not the loaded library
    put(
        &r,
        "proc/self/maps",
        b"a-b r-xp 0 0:0 1 /usr/lib/aarch64-linux-gnu/libc.so.6\na-b r--p 0 0:0 1 /opt/x/libc.so.6\n",
    );
    assert_eq!(injected(&r).glibc().unwrap(), "2.39");
    // none mapped: absent
    put(&r, "proc/self/maps", b"a-b r-xp 0 0:0 1 /usr/bin/x\n");
    assert_eq!(injected(&r).glibc(), Err(ProbeError::Absent));
    // mapped but the file has no banner: unreadable, never "no glibc"
    put(
        &r,
        "proc/self/maps",
        b"a-b r-xp 0 0:0 1 /usr/lib/aarch64-linux-gnu/libc.so.6\n",
    );
    put(
        &r,
        "usr/lib/aarch64-linux-gnu/libc.so.6",
        b"\x7fELF nothing here",
    );
    assert_eq!(injected(&r).glibc(), Err(ProbeError::Unreadable));
    // two different banners: ambiguous
    put(
        &r,
        "usr/lib/aarch64-linux-gnu/libc.so.6",
        b"release version 2.39.\0release version 2.40.\0",
    );
    assert_eq!(injected(&r).glibc(), Err(ProbeError::Ambiguous));
    // the same banner twice: still ambiguous, the banner appears exactly once (A4; check-your-work A3)
    put(
        &r,
        "usr/lib/aarch64-linux-gnu/libc.so.6",
        b"release version 2.39.\0release version 2.39.\0",
    );
    assert_eq!(injected(&r).glibc(), Err(ProbeError::Ambiguous));
    // a path with `..` in the maps is refused, never followed
    put(
        &r,
        "proc/self/maps",
        b"a-b r-xp 0 0:0 1 /usr/lib/../../etc/libc.so.6\n",
    );
    assert_eq!(injected(&r).glibc(), Err(ProbeError::Unreadable));
    let _ = std::fs::remove_dir_all(r);
}

/// The coordinator's rule (4 November 2026): an empty kernel or glibc result is refused and never becomes "" (an
/// empty fact passes every artifact target at verification step 5).
#[test]
fn an_empty_kernel_or_glibc_probe_result_is_refused_never_empty() {
    let r = root("empty-facts");
    fsp01_like(&r);
    for kernel in [&b""[..], b"\n", b" \n", b"6.8.0 x\n"] {
        put(&r, "proc/sys/kernel/osrelease", kernel);
        assert_eq!(
            injected(&r).kernel(),
            Err(ProbeError::Unreadable),
            "{kernel:?}"
        );
    }
    put(&r, "proc/sys/kernel/osrelease", b"6.8.0-1030-bluefield\n");
    for banner in [
        &b"release version .\0"[..],
        b"release version \0",
        b"release version 2\0",
        b"release version 2..39\0",
    ] {
        put(&r, "usr/lib/aarch64-linux-gnu/libc.so.6", banner);
        assert_eq!(
            injected(&r).glibc(),
            Err(ProbeError::Unreadable),
            "{banner:?}"
        );
    }
    // and the snapshot names them instead of carrying "" (exit 78 through StartupError::Facts)
    put(&r, "proc/sys/kernel/osrelease", b"\n");
    let e = snapshot(&injected(&r)).unwrap_err();
    assert!(
        e.facts
            .iter()
            .any(|(n, why)| *n == "os.kernel" && *why == ProbeError::Unreadable),
        "{e}"
    );
    assert!(
        e.facts
            .iter()
            .any(|(n, why)| *n == "os.glibc" && *why == ProbeError::Unreadable),
        "{e}"
    );
    assert_eq!(super::StartupError::Facts(e).exit_code(), super::EX_CONFIG);
    let _ = std::fs::remove_dir_all(r);
}

#[test]
fn systemd_needs_exactly_one_shared_library_name() {
    let r = root("sd");
    assert_eq!(injected(&r).systemd(), Err(ProbeError::Absent));
    put(
        &r,
        &format!("{}/libsystemd-shared-255.so", multiarch_systemd()),
        b"",
    );
    assert_eq!(injected(&r).systemd().unwrap(), "255");
    // a non-numeric suffix is not a version
    put(
        &r,
        &format!("{}/libsystemd-shared-255.4-1.so", multiarch_systemd()),
        b"",
    );
    assert_eq!(injected(&r).systemd().unwrap(), "255");
    put(
        &r,
        &format!("{}/libsystemd-shared-256.so", multiarch_systemd()),
        b"",
    );
    assert_eq!(injected(&r).systemd(), Err(ProbeError::Ambiguous));
    let _ = std::fs::remove_dir_all(r);
}

/// os-release(5): quoting, the `/usr/lib` fallback, a key given twice is ambiguous even with the same value (keyed
/// on the key), and the result obeys the manifest `target.os` grammar (`nv_stx_package::manifest::valid_target_os`).
#[test]
fn os_release_unquotes_falls_back_and_refuses_duplicates_and_bad_forms() {
    let r = root("os");
    assert_eq!(injected(&r).os(), Err(ProbeError::Absent));
    put(&r, "usr/lib/os-release", b"ID=debian\nVERSION_ID=\"12\"\n");
    assert_eq!(injected(&r).os().unwrap(), "debian-12");
    let cases: [(&[u8], Result<&str, ProbeError>); 10] = [
        (b"ID='ubuntu'\nVERSION_ID='24.04'\n", Ok("ubuntu-24.04")),
        (
            b"# c\n\nID=\"ubuntu\"\nVERSION_ID=\"24.04\"\n",
            Ok("ubuntu-24.04"),
        ),
        (
            b"ID=ubuntu\nID=debian\nVERSION_ID=24.04\n",
            Err(ProbeError::Ambiguous),
        ),
        (
            b"ID=ubuntu\nID=ubuntu\nVERSION_ID=24.04\n",
            Err(ProbeError::Ambiguous),
        ),
        (
            b"ID=ubuntu\nVERSION_ID=24.04\nVERSION_ID=\"24.04\"\n",
            Err(ProbeError::Ambiguous),
        ),
        (b"ID=ubuntu\n", Err(ProbeError::Absent)),
        (
            b"ID=\"ubuntu\nVERSION_ID=24.04\n",
            Err(ProbeError::Unreadable),
        ),
        (
            b"ID=Ubuntu\nVERSION_ID=24.04\n",
            Err(ProbeError::Unreadable),
        ),
        (b"ID=\"\"\nVERSION_ID=24.04\n", Err(ProbeError::Unreadable)),
        (
            b"ID=\"ub untu\"\nVERSION_ID=24.04\n",
            Err(ProbeError::Unreadable),
        ),
    ];
    for (text, want) in cases {
        put(&r, "etc/os-release", text);
        assert_eq!(
            injected(&r).os(),
            want.map(str::to_owned),
            "{}",
            String::from_utf8_lossy(text)
        );
    }
    let _ = std::fs::remove_dir_all(r);
}

/// Owner ruling G2-R3: MemTotal from `<root>/proc/meminfo`. ALLOW: the one `MemTotal: <n> kB` line is n × 1024
/// bytes, whatever the other lines say. DENY: no file is absent; no such line, two of them, another unit, a non-decimal,
/// zero, a trailing word and a product over `u64` are each unreadable, never a default.
#[test]
fn mem_total_is_parsed_and_a_malformed_or_missing_line_is_refused() {
    let r = root("meminfo");
    let p = PlatformProber::uninjected_for_test(&r);
    assert_eq!(p.mem_total_bytes(), Err(ProbeError::Absent));
    put(
        &r,
        "proc/meminfo",
        b"MemTotal:       16303472 kB\nMemFree:          123 kB\nMemAvailable:   9 kB\n",
    );
    assert_eq!(p.mem_total_bytes(), Ok(16_303_472 * 1024));
    let max_kb = u64::MAX / 1024;
    put(
        &r,
        "proc/meminfo",
        format!("MemTotal: {max_kb} kB\n").as_bytes(),
    );
    assert_eq!(p.mem_total_bytes(), Ok(max_kb * 1024));
    for bad in [
        "MemFree: 1 kB\n".to_owned(),
        "MemTotal: 1 kB\nMemTotal: 1 kB\n".to_owned(),
        "MemTotal: 1 MB\n".to_owned(),
        "MemTotal: 1\n".to_owned(),
        "MemTotal: -1 kB\n".to_owned(),
        "MemTotal: 0x10 kB\n".to_owned(),
        "MemTotal: 0 kB\n".to_owned(),
        "MemTotal: 1 kB extra\n".to_owned(),
        format!("MemTotal: {} kB\n", max_kb + 1),
        String::new(),
    ] {
        put(&r, "proc/meminfo", bad.as_bytes());
        assert_eq!(p.mem_total_bytes(), Err(ProbeError::Unreadable), "{bad:?}");
    }
    let _ = std::fs::remove_dir_all(r);
}

/// Owner ruling G2-R3: the interface names of `<root>/sys/class/net`. ALLOW: sorted, whatever the directory order;
/// exactly `MAX_NICS` passes. DENY: no directory or an empty one is absent; one more than `MAX_NICS`, or a name with a
/// control character, whitespace or `=`, makes the whole fact unreadable, never a shortened list.
#[test]
fn the_interface_names_are_sorted_bounded_and_checked() {
    use nv_stx_topology::report::MAX_NICS;
    let r = root("net");
    let p = PlatformProber::uninjected_for_test(&r);
    assert_eq!(p.nic_names(), Err(ProbeError::Absent));
    let net = r.join("sys/class/net");
    std::fs::create_dir_all(&net).unwrap();
    assert_eq!(p.nic_names(), Err(ProbeError::Absent));
    for n in ["pf0hpf", "p0", "tmfifo_net0", "lo", "oob_net0"] {
        std::fs::create_dir_all(net.join(n)).unwrap();
    }
    assert_eq!(
        p.nic_names().unwrap(),
        ["lo", "oob_net0", "p0", "pf0hpf", "tmfifo_net0"]
    );
    for bad in ["bad\u{1}name", "has space", "p=1"] {
        std::fs::create_dir_all(net.join(bad)).unwrap();
        assert_eq!(p.nic_names(), Err(ProbeError::Unreadable), "{bad:?}");
        std::fs::remove_dir(net.join(bad)).unwrap();
    }
    for i in 5..MAX_NICS {
        std::fs::create_dir_all(net.join(format!("eth{i:03}"))).unwrap();
    }
    assert_eq!(p.nic_names().unwrap().len(), MAX_NICS);
    std::fs::create_dir_all(net.join("zz_one_more")).unwrap();
    assert_eq!(p.nic_names(), Err(ProbeError::Unreadable));
    let _ = std::fs::remove_dir_all(r);
}

#[test]
fn an_oversized_source_is_refused_unread() {
    let r = root("k");
    put(&r, "proc/sys/kernel/osrelease", &vec![b'6'; 8 << 10]);
    assert_eq!(injected(&r).kernel(), Err(ProbeError::Unreadable));
    let _ = std::fs::remove_dir_all(r);
}

/// /check-security L1 (B2 "only below the probe root"): DENY, a fixture symlink that leaves the probe root is refused
/// (`Unreadable`), the file it names is never read; PRESERVE, a symlink to a file inside the root is followed.
#[test]
fn a_symlink_out_of_the_probe_root_is_refused() {
    let r = root("link");
    let outside = root("link-outside");
    put(&outside, "osrelease", b"6.6.6-elsewhere\n");
    let k = r.join("proc/sys/kernel/osrelease");
    std::fs::create_dir_all(k.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(outside.join("osrelease"), &k).unwrap();
    assert_eq!(injected(&r).kernel(), Err(ProbeError::Unreadable));
    std::fs::remove_file(&k).unwrap();
    put(
        &r,
        "proc/sys/kernel/osrelease-target",
        b"6.8.0-1030-bluefield\n",
    );
    std::os::unix::fs::symlink(r.join("proc/sys/kernel/osrelease-target"), &k).unwrap();
    assert_eq!(injected(&r).kernel().unwrap(), "6.8.0-1030-bluefield");
    let _ = std::fs::remove_dir_all(r);
    let _ = std::fs::remove_dir_all(outside);
}

/// The XO's fail-closed rule: on an empty root every fact is named at once, by the injected prober and by the
/// production card prober (no injection bit) alike; never a default. Host-independent: no probe reads the build host's
/// `/`. `cpu_features` with no cpuinfo is no features (fail closed at step 5), so it is never named.
#[test]
fn the_snapshot_names_every_missing_fact_at_once() {
    let empty = root("empty");
    let e = snapshot(&injected(&empty)).unwrap_err();
    let names: Vec<&str> = e.facts.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names,
        [
            "os",
            "os.kernel",
            "os.glibc",
            "os.systemd",
            "os.cgroup_mode",
            "card.part_number",
            "card.psid",
            "card.generation",
            "card.execution_mode",
            "firmware",
            "os.bsp",
            "doca.release",
        ]
    );
    assert!(e.facts.iter().all(|(_, why)| *why == ProbeError::Absent));
    let shown = e.to_string();
    assert!(
        shown.contains("card.psid (absent)") && shown.contains("os.kernel (absent)"),
        "{shown}"
    );

    // the production card prober (no injection bit: every card fact from the card's own files, in every build) over
    // the same empty root, never over the build host's `/`, whose sysfs and DMI vary by host: it too names every fact
    // at once, all absent, and invents none
    let e = snapshot(&PlatformProber::uninjected_for_test(&empty)).unwrap_err();
    let uninjected: Vec<&str> = e.facts.iter().map(|(n, _)| *n).collect();
    assert_eq!(uninjected, names, "{e}");
    assert!(e.facts.iter().all(|(_, why)| *why == ProbeError::Absent));
    let _ = std::fs::remove_dir_all(empty);
}

const CARD_NAMES: [&str; 7] = [
    "card.part_number",
    "card.psid",
    "card.generation",
    "card.execution_mode",
    "firmware",
    "os.bsp",
    "doca.release",
];

/// DENY (B2; runs in every build, the default one included): the SAME fixture root, card-facts file present, read
/// without the injection bit, reports all seven card facts Absent. The PRESERVE twin below differs in that one bit.
#[test]
fn the_card_facts_file_is_never_read_without_the_injection_bit() {
    let r = root("deny");
    fsp01_like(&r);
    put(
        &r,
        "nv-stx-test/card-facts",
        card_facts_text(&oracle::read()).as_bytes(),
    );
    let e = snapshot(&PlatformProber::uninjected_for_test(&r)).unwrap_err();
    let names: Vec<&str> = e.facts.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, CARD_NAMES, "{e}");
    assert!(e.facts.iter().all(|(_, why)| *why == ProbeError::Absent));
    let _ = std::fs::remove_dir_all(r);
}

/// DENY, build half (default build): without the feature even the injected prober has no card-fact source; the read is
/// compiled out.
#[cfg(not(feature = "bed-probe-root"))]
#[test]
fn without_the_feature_the_injected_prober_reads_no_card_facts() {
    let r = root("nofeat");
    fsp01_like(&r);
    put(
        &r,
        "nv-stx-test/card-facts",
        card_facts_text(&oracle::read()).as_bytes(),
    );
    let e = snapshot(&injected(&r)).unwrap_err();
    let names: Vec<&str> = e.facts.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, CARD_NAMES, "{e}");
    let _ = std::fs::remove_dir_all(r);
}

/// PRESERVE (feature `bed-probe-root`): the same root, injected, completes the snapshot with exactly the fixture's
/// values (the BOM's); `doca=none` is an explicit "no DOCA".
#[cfg(feature = "bed-probe-root")]
#[test]
fn the_injected_prober_reads_the_card_facts_file() {
    let r = root("preserve");
    fsp01_like(&r);
    let bom = oracle::read();
    put(
        &r,
        "nv-stx-test/card-facts",
        card_facts_text(&bom).as_bytes(),
    );
    let s = snapshot(&injected(&r)).unwrap();
    assert_eq!(s.card_psid, bom.psid);
    assert_eq!(s.card_part_number, bom.part_number);
    assert_eq!(s.firmware, bom.firmware);
    assert_eq!(s.bsp, bom.bsp);
    assert_eq!(s.doca.as_deref(), Some(bom.doca.as_str()));
    assert_eq!(s.kernel, bom.kernel);
    assert!(
        s.cpu_features.is_empty(),
        "no cpuinfo under the root: no features, none invented"
    );
    let none = card_facts_text(&bom).replace(&format!("doca={}", bom.doca), "doca=none");
    put(&r, "nv-stx-test/card-facts", none.as_bytes());
    assert_eq!(snapshot(&injected(&r)).unwrap().doca, None);
    let _ = std::fs::remove_dir_all(r);
}

/// The card-facts grammar (B2): exactly the seven keys; a duplicate KEY (even an identical line) is ambiguous, an
/// unknown key or a malformed line is unreadable, a key not given is absent, an empty value is unreadable.
#[cfg(feature = "bed-probe-root")]
#[test]
fn the_card_facts_grammar_fails_closed() {
    let r = root("grammar");
    fsp01_like(&r);
    let good = card_facts_text(&oracle::read());
    let psid = |text: &str| {
        put(&r, "nv-stx-test/card-facts", text.as_bytes());
        snapshot(&injected(&r))
            .unwrap_err()
            .facts
            .into_iter()
            .find(|(n, _)| *n == "card.psid")
            .map(|(_, why)| why)
    };
    assert!(
        good.contains("psid=MT_0000000884\n"),
        "harness: fixture psid"
    );
    assert_eq!(
        psid(&format!("{good}psid=MT_0000000884\n")),
        Some(ProbeError::Ambiguous),
        "identical duplicate line"
    );
    assert_eq!(
        psid(&format!("{good}psid=MT_1\n")),
        Some(ProbeError::Ambiguous)
    );
    assert_eq!(
        psid(&format!("{good}colour=blue\n")),
        Some(ProbeError::Unreadable)
    );
    assert_eq!(
        psid(&format!("{good}not a pair\n")),
        Some(ProbeError::Unreadable)
    );
    assert_eq!(
        psid(&good.replace("psid=MT_0000000884\n", "")),
        Some(ProbeError::Absent)
    );
    assert_eq!(
        psid(&good.replace("psid=MT_0000000884", "psid=")),
        Some(ProbeError::Unreadable)
    );
    // an unknown key makes every card fact unreadable, all seven named
    put(
        &r,
        "nv-stx-test/card-facts",
        format!("{good}x=1\n").as_bytes(),
    );
    let e = snapshot(&injected(&r)).unwrap_err();
    assert_eq!(e.facts.len(), 7, "{e}");
    let _ = std::fs::remove_dir_all(r);
}

/// fsp01's OS files plus the committed card-facts probe root (`tests/data/card-facts-fsp01/`, copied from the
/// redacted unprivileged capture of 6 November 2026), under a fresh temp root.
fn fsp01_card_root(tag: &str) -> PathBuf {
    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        let entries = std::fs::read_dir(from).unwrap_or_else(|e| {
            panic!(
                "harness: fixture {} unreadable (NO DATA): {e}",
                from.display()
            )
        });
        for e in entries {
            let e = e.unwrap();
            let dst = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_tree(&e.path(), &dst);
            } else {
                std::fs::copy(e.path(), dst).unwrap();
            }
        }
    }
    let r = root(tag);
    fsp01_like(&r);
    for top in ["sys", "opt"] {
        copy_tree(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/data/card-facts-fsp01")
                .join(top),
            &r.join(top),
        );
    }
    for f in [
        "sys/class/infiniband/mlx5_3/fw_ver",
        "sys/class/net/pf0hpf/phys_port_name",
        "sys/devices/virtual/dmi/id/bios_version",
        "sys/devices/virtual/dmi/id/product_sku",
        "opt/mellanox/doca/VERSION",
    ] {
        assert!(
            r.join(f).is_file(),
            "harness: fixture {f} not copied (NO DATA)"
        );
    }
    r
}

/// The production card prober (no injection bit, in every build) under a fixture root.
fn card_prober(r: &Path) -> PlatformProber {
    PlatformProber::uninjected_for_test(r)
}

/// The two values the redacted unprivileged fsp01 capture of 6 November 2026 recorded for the part number and DOCA
/// (`evidence/runs/ex-d0-02-card-facts-fsp01-20261106/card-facts-unpriv.txt`), read by plain text search: the
/// `product_sku: ` line of the `== dmi` block, and the content line `cat` printed after the listing of the DOCA
/// install directory, the last line before `== dmi`. Independent of the probes and of the fixture files.
mod capture {
    pub(super) struct Facts {
        pub(super) product_sku: String,
        pub(super) doca_version: String,
    }
    pub(super) fn read() -> Facts {
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
                "../../evidence/runs/ex-d0-02-card-facts-fsp01-20261106/card-facts-unpriv.txt",
            ),
        )
        .unwrap_or_else(|e| panic!("harness: the fsp01 capture is not readable (NO DATA): {e}"));
        let lines: Vec<&str> = text.lines().collect();
        let sku: Vec<&str> = lines
            .iter()
            .filter_map(|l| l.strip_prefix("product_sku: "))
            .collect();
        assert_eq!(sku.len(), 1, "harness: one product_sku line (NO DATA)");
        let dmi = lines
            .iter()
            .position(|l| *l == "== dmi")
            .expect("harness: no `== dmi` block (NO DATA)");
        // the listing shows a root-owned 0644 `VERSION` of 9 bytes (8 characters and the newline)
        assert!(
            lines[..dmi].iter().any(|l| l.starts_with("-rw-r--r--")
                && l.contains(" root root    9 ")
                && l.ends_with(" VERSION")),
            "harness: the capture lists no root-owned 0644 9-byte VERSION (NO DATA)"
        );
        Facts {
            product_sku: sku[0].to_owned(),
            doca_version: lines[dmi - 1].to_owned(),
        }
    }
}

/// EX-D0-02: on fsp01's captured files all seven card facts come out: the five sysfs ones in exactly the BOM's form
/// (oracle: the committed r3 BOM, whose five are r2's), the part number as DMI `product_sku` and DOCA as the install's
/// `VERSION` (oracle: the capture's own lines; r3 records the same DMI form, XO ruling (b) of 7 November 2026). The
/// snapshot then completes.
#[test]
fn ex_d0_02_fsp01s_files_give_all_seven_card_facts() {
    let r = fsp01_card_root("cf-fsp01");
    let p = card_prober(&r);
    let bom = oracle::read();
    assert_eq!(p.card("psid").unwrap(), bom.psid);
    assert_eq!(p.card("firmware").unwrap(), bom.firmware);
    assert_eq!(p.card("generation").unwrap(), bom.generation);
    assert_eq!(p.card("execution_mode").unwrap(), bom.execution_mode);
    assert_eq!(p.card("bsp").unwrap(), bom.bsp);
    assert_eq!(
        (
            bom.psid.as_str(),
            bom.firmware.as_str(),
            bom.generation.as_str(),
            bom.execution_mode.as_str(),
            bom.bsp.as_str()
        ),
        ("MT_0000000884", "32.50.1002", "bf3", "dpu", "4.16.0.14075"),
        "harness: r3 BOM card facts"
    );
    let cap = capture::read();
    assert_eq!(
        (cap.product_sku.as_str(), cap.doca_version.as_str()),
        ("900-9D3B6-00CV-AA0", "3.5.0098"),
        "harness: capture part number and DOCA"
    );
    assert_eq!(p.card("part_number").unwrap(), cap.product_sku);
    assert_eq!(p.card("doca").unwrap(), cap.doca_version);
    // the capture's DOCA is the BOM's `doca.release` and its SKU the r3 BOM's `card.part_number`
    assert_eq!(cap.doca_version, bom.doca, "harness: capture DOCA = BOM");
    assert_eq!(
        cap.product_sku, bom.part_number,
        "harness: capture SKU = r3"
    );
    let s = snapshot(&p).unwrap();
    assert_eq!(s.card_part_number, cap.product_sku);
    assert_eq!(s.doca.as_deref(), Some(cap.doca_version.as_str()));
    assert_eq!(
        (
            s.card_psid.as_str(),
            s.firmware.as_str(),
            s.card_generation.as_str(),
            s.execution_mode.as_str(),
            s.bsp.as_str()
        ),
        (
            bom.psid.as_str(),
            bom.firmware.as_str(),
            bom.generation.as_str(),
            bom.execution_mode.as_str(),
            bom.bsp.as_str()
        )
    );
    let _ = std::fs::remove_dir_all(r);
}

/// EX-D0-02 DENY: a DOCA `VERSION` outside `<digits>(.<digits>)+` (the dpkg-style `3.5.0098-1`, a prefix, an empty
/// segment, inner or extra whitespace, a second line, over 64 bytes) is unreadable, never cut into the release; a
/// missing file is absent. PRESERVE: the captured content, with or without its newline, gives the release.
#[test]
fn ex_d0_02_a_doca_version_not_in_release_form_is_unreadable() {
    let r = fsp01_card_root("cf-doca");
    let p = card_prober(&r);
    let f = "opt/mellanox/doca/VERSION";
    assert_eq!(p.card("doca").unwrap(), "3.5.0098");
    for bad in [
        &b"3.5.0098-1\n"[..],
        b"3.5.0098-1",
        b"v3.5.0098\n",
        b"3\n",
        b"3..5\n",
        b".3.5\n",
        b"3.5.\n",
        b"3.5.0098 \n",
        b"3.5.0098\n\n",
        b"3.5.0098\r\n",
        b"\n",
        b"",
    ] {
        put(&r, f, bad);
        assert_eq!(
            p.card("doca"),
            Err(ProbeError::Unreadable),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    let long = format!("{}\n", ["1"; 33].join("."));
    assert_eq!(long.len(), 66, "harness: 65-byte value");
    put(&r, f, long.as_bytes());
    assert_eq!(p.card("doca"), Err(ProbeError::Unreadable));
    let at_cap = format!("{}.12\n", ["1"; 31].join("."));
    assert_eq!(at_cap.len(), 65, "harness: 64-byte value");
    put(&r, f, at_cap.as_bytes());
    assert_eq!(p.card("doca").unwrap(), at_cap.trim_end());
    put(&r, f, b"3.5.0098");
    assert_eq!(p.card("doca").unwrap(), "3.5.0098");
    std::fs::remove_file(r.join(f)).unwrap();
    assert_eq!(p.card("doca"), Err(ProbeError::Absent));
    let e = snapshot(&p).unwrap_err();
    assert_eq!(e.facts, [("doca.release", ProbeError::Absent)], "{e}");
    let _ = std::fs::remove_dir_all(r);
}

/// EX-D0-02 DENY: no DMI `product_sku` is an absent part number, never a default and never the VPD form; an empty,
/// over-long or non-printable one is unreadable. PRESERVE: the captured SKU gives the part number.
#[test]
fn ex_d0_02_without_a_product_sku_the_part_number_is_absent() {
    let r = fsp01_card_root("cf-sku");
    let p = card_prober(&r);
    let f = "sys/devices/virtual/dmi/id/product_sku";
    assert_eq!(p.card("part_number").unwrap(), "900-9D3B6-00CV-AA0");
    for bad in [
        &b"\n"[..],
        b"",
        b"900-9D3B6\t00CV-AA0\n",
        b"900-9D3B6-00CV-AA0\n\n",
        &[b'9'; 65][..],
    ] {
        put(&r, f, bad);
        assert_eq!(
            p.card("part_number"),
            Err(ProbeError::Unreadable),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    put(&r, f, &[b'9'; 64]);
    assert_eq!(p.card("part_number").unwrap(), "9".repeat(64));
    std::fs::remove_file(r.join(f)).unwrap();
    assert_eq!(p.card("part_number"), Err(ProbeError::Absent));
    let e = snapshot(&p).unwrap_err();
    assert_eq!(e.facts, [("card.part_number", ProbeError::Absent)], "{e}");
    // the other DMI facts do not depend on it
    assert_eq!(p.card("bsp").unwrap(), "4.16.0.14075");
    let _ = std::fs::remove_dir_all(r);
}

/// EX-D0-02 end to end through the presets the core package ships (`packaging/core/share`; the XO's ruling (a) of
/// 7 November 2026). ALLOW: the production card prober's snapshot of fsp01's captured files passes the preflight
/// against r3, which `empty-core@2` binds. DENY on the real record: `empty-core@1` still resolves, still binds r2, and
/// r2 refuses the same snapshot with exit 69 on `card.part_number` alone (VPD form expected, DMI form found). The
/// resolved BOMs are checked against the committed evidence records, never the shipped copies alone.
#[test]
fn ex_d0_02_r3_admits_the_fsp01_snapshot_and_r2_refuses_it_on_the_part_number() {
    let r = fsp01_card_root("cf-preflight");
    let s = snapshot(&card_prober(&r)).unwrap();
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let share = repo.join("packaging/core/share");
    let evidence = |rev: &str| {
        BomExpectation::from_json(
            &std::fs::read_to_string(repo.join(format!(
                "evidence/bom/bf3-b3220-fsp01-dev-{rev}/bom.json.raw"
            )))
            .unwrap_or_else(|e| panic!("harness: BOM {rev} unreadable (NO DATA): {e}")),
        )
        .unwrap()
    };
    let preset = |revision: u32| PresetRef {
        name: "empty-core".into(),
        revision: NonZeroU32::new(revision).unwrap(),
    };

    let r3 = super::preset::resolve(&share, &preset(2))
        .unwrap_or_else(|e| panic!("exit 78: {e}"))
        .bom;
    assert_eq!(r3, evidence("r3"));
    let (node, platform) = super::facts::admit(&r3, &s).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(node.part_number, "900-9D3B6-00CV-AA0");
    assert_eq!(node.doca.as_deref(), Some("3.5.0098"));
    assert_eq!(platform.card, "bf3-b3220");

    let r2 = super::preset::resolve(&share, &preset(1))
        .unwrap_or_else(|e| panic!("exit 78: {e}"))
        .bom;
    assert_eq!(r2, evidence("r2"));
    let e = super::facts::admit(&r2, &s).unwrap_err();
    assert_eq!(e.exit_code(), EX_UNAVAILABLE, "{e}");
    match &e {
        StartupError::Platform(p) => assert_eq!(
            p.mismatches,
            [Mismatch {
                dimension: Dimension::CardPart,
                expected: Some("900-9D3B6-00CV-A_Ax".into()),
                found: Some("900-9D3B6-00CV-AA0".into()),
            }],
            "{e}"
        ),
        other => panic!("expected Platform, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(r);
}

/// `--probe-facts`'s report (`report_for`): one line per probed fact in probe order, from the same reads as the
/// snapshot. On the fsp01 fixture every line has a value, the card ones equal the snapshot's fields, and the snapshot
/// completes; with the host-PF representors removed exactly `card.execution_mode` is absent in both.
#[test]
fn the_fact_report_lists_every_fact_in_order_from_the_snapshot_reads() {
    let r = fsp01_card_root("cf-report");
    let (lines, s) = super::probe::report_for(&card_prober(&r), DeploymentProfile::Bluefield);
    let s = s.unwrap();
    let names: Vec<&str> = lines.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names,
        [
            "triple",
            "os",
            "os.kernel",
            "os.glibc",
            "os.systemd",
            "os.cgroup_mode",
            "cpu_features",
            "card.part_number",
            "card.psid",
            "card.generation",
            "card.execution_mode",
            "firmware",
            "os.bsp",
            "doca.release",
        ]
    );
    let value = |name: &str| {
        lines
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| v.clone().ok())
            .unwrap()
    };
    assert_eq!(value("card.part_number"), s.card_part_number);
    assert_eq!(value("card.psid"), s.card_psid);
    assert_eq!(value("card.execution_mode"), s.execution_mode);
    assert_eq!(Some(value("doca.release")), s.doca);
    assert_eq!(value("os.kernel"), s.kernel);
    assert_eq!(value("cpu_features"), "", "no cpuinfo: no features");
    for dev in ["pf0hpf", "pf1hpf"] {
        std::fs::remove_dir_all(r.join("sys/class/net").join(dev)).unwrap();
    }
    let (lines, s) = super::probe::report_for(&card_prober(&r), DeploymentProfile::Bluefield);
    let missing: Vec<(&str, ProbeError)> = lines
        .iter()
        .filter_map(|(n, v)| v.as_ref().err().map(|e| (*n, *e)))
        .collect();
    assert_eq!(
        missing,
        [("card.execution_mode", ProbeError::Absent)],
        "{lines:?}"
    );
    assert_eq!(
        s.unwrap_err().facts,
        [("card.execution_mode", ProbeError::Absent)]
    );
    let _ = std::fs::remove_dir_all(r);
}

/// EX-D0-02: with the host-PF representors removed the execution mode is absent, never `nic` or any default; a VF
/// representor or an uplink is not a host PF; PRESERVE, one host-PF representor gives `dpu` again.
#[test]
fn ex_d0_02_without_host_pf_representors_the_execution_mode_is_absent() {
    let r = fsp01_card_root("cf-norep");
    for dev in ["pf0hpf", "pf1hpf"] {
        std::fs::remove_dir_all(r.join("sys/class/net").join(dev)).unwrap();
    }
    let p = card_prober(&r);
    assert_eq!(p.card("execution_mode"), Err(ProbeError::Absent));
    // the other facts do not depend on the representors
    assert_eq!(p.card("psid").unwrap(), "MT_0000000884");
    for name in [
        &b"c1pf0vf0\n"[..],
        b"pf0vf0\n",
        b"cpf0\n",
        b"c1pf\n",
        b"c1pf0 \n",
    ] {
        put(&r, "sys/class/net/x/phys_port_name", name);
        assert_eq!(
            p.card("execution_mode"),
            Err(ProbeError::Absent),
            "{}",
            String::from_utf8_lossy(name)
        );
    }
    put(&r, "sys/class/net/x/phys_port_name", b"c1pf0\n");
    assert_eq!(p.card("execution_mode").unwrap(), "dpu");
    std::fs::remove_dir_all(r.join("sys/class/net")).unwrap();
    assert_eq!(p.card("execution_mode"), Err(ProbeError::Absent));
    let _ = std::fs::remove_dir_all(r);
}

/// EX-D0-02: two functions disagreeing on `fw_ver` make the firmware unreadable, never "first wins"; so does a
/// function without the attribute. PRESERVE: the agreeing fixture gives the value.
#[test]
fn ex_d0_02_functions_disagreeing_on_fw_ver_are_unreadable() {
    let r = fsp01_card_root("cf-fw");
    let p = card_prober(&r);
    assert_eq!(p.card("firmware").unwrap(), "32.50.1002");
    put(&r, "sys/class/infiniband/mlx5_3/fw_ver", b"32.50.1000\n");
    assert_eq!(p.card("firmware"), Err(ProbeError::Unreadable));
    let e = snapshot(&p).unwrap_err();
    assert!(
        e.facts.contains(&("firmware", ProbeError::Unreadable)),
        "{e}"
    );
    // the other attributes still agree
    assert_eq!(p.card("psid").unwrap(), "MT_0000000884");
    std::fs::remove_file(r.join("sys/class/infiniband/mlx5_3/fw_ver")).unwrap();
    assert_eq!(p.card("firmware"), Err(ProbeError::Unreadable));
    std::fs::remove_dir_all(r.join("sys/class/infiniband")).unwrap();
    assert_eq!(p.card("firmware"), Err(ProbeError::Absent));
    assert_eq!(p.card("psid"), Err(ProbeError::Absent));
    let _ = std::fs::remove_dir_all(r);
}

/// EX-D0-02: the generation needs a listed `hca_type` on every function and a DMI `product_name` of the same
/// generation; a disagreement either way is unreadable.
#[test]
fn ex_d0_02_the_generation_needs_hca_type_and_dmi_to_agree() {
    let r = fsp01_card_root("cf-gen");
    let p = card_prober(&r);
    assert_eq!(p.card("generation").unwrap(), "bf3");
    put(
        &r,
        "sys/devices/virtual/dmi/id/product_name",
        b"BlueField-2 DPU\n",
    );
    assert_eq!(p.card("generation"), Err(ProbeError::Unreadable));
    put(
        &r,
        "sys/devices/virtual/dmi/id/product_name",
        b"BlueField-3 DPU\n",
    );
    put(&r, "sys/class/infiniband/mlx5_1/hca_type", b"MT41686\n");
    assert_eq!(p.card("generation"), Err(ProbeError::Unreadable));
    for d in 0..4 {
        put(
            &r,
            &format!("sys/class/infiniband/mlx5_{d}/hca_type"),
            b"MT41686\n",
        );
    }
    // agreed, but not a listed device ID: never mapped by guess
    assert_eq!(p.card("generation"), Err(ProbeError::Unreadable));
    for d in 0..4 {
        put(
            &r,
            &format!("sys/class/infiniband/mlx5_{d}/hca_type"),
            b"MT41692\n",
        );
    }
    assert_eq!(p.card("generation").unwrap(), "bf3");
    std::fs::remove_file(r.join("sys/devices/virtual/dmi/id/product_name")).unwrap();
    assert_eq!(p.card("generation"), Err(ProbeError::Absent));
    let _ = std::fs::remove_dir_all(r);
}

/// EX-D0-02 bounds and the existing symlink policy: a class directory over its entry cap is unreadable; a device
/// symlink leaving the probe root is refused (its target is never read), and one inside the root, as sysfs links
/// into `/sys/devices`, is followed.
#[test]
fn ex_d0_02_class_directories_are_bounded_and_stay_below_the_root() {
    let r = fsp01_card_root("cf-bound");
    let p = card_prober(&r);
    for i in 0..1025 {
        std::fs::create_dir_all(r.join(format!("sys/class/net/veth{i}"))).unwrap();
    }
    assert_eq!(p.card("execution_mode"), Err(ProbeError::Unreadable));

    let outside = root("cf-outside");
    put(&outside, "mlx5_9/board_id", b"MT_9999999999\n");
    let ib = r.join("sys/class/infiniband");
    std::os::unix::fs::symlink(outside.join("mlx5_9"), ib.join("mlx5_9")).unwrap();
    assert_eq!(p.card("psid"), Err(ProbeError::Unreadable));
    std::fs::remove_file(ib.join("mlx5_9")).unwrap();
    let dev = r.join("sys/devices/pci0000:00/mlx5_9");
    std::fs::create_dir_all(&dev).unwrap();
    std::fs::write(dev.join("board_id"), b"MT_0000000884\n").unwrap();
    std::os::unix::fs::symlink(&dev, ib.join("mlx5_9")).unwrap();
    assert_eq!(p.card("psid").unwrap(), "MT_0000000884");
    let _ = std::fs::remove_dir_all(r);
    let _ = std::fs::remove_dir_all(outside);
}

/// The bed file wins in the `bed-probe-root` build only: on one root holding both fsp01's sysfs and a card-facts file
/// with a different firmware, the injected prober reads the file (all seven, so the snapshot completes) and the
/// uninjected one reads sysfs.
#[cfg(feature = "bed-probe-root")]
#[test]
fn ex_d0_02_the_bed_file_wins_only_for_the_injected_prober() {
    let r = fsp01_card_root("cf-bed");
    let bom = oracle::read();
    let text = card_facts_text(&bom)
        .replace(&format!("firmware={}", bom.firmware), "firmware=99.99.9999")
        .replace(
            &format!("part_number={}", bom.part_number),
            "part_number=900-TEST-FILE",
        );
    assert!(
        text.contains("firmware=99.99.9999\n") && text.contains("part_number=900-TEST-FILE\n"),
        "harness: file firmware and part number"
    );
    put(&r, "nv-stx-test/card-facts", text.as_bytes());
    assert_eq!(injected(&r).card("firmware").unwrap(), "99.99.9999");
    assert_eq!(injected(&r).card("part_number").unwrap(), "900-TEST-FILE");
    assert_eq!(snapshot(&injected(&r)).unwrap().firmware, "99.99.9999");
    assert_eq!(card_prober(&r).card("firmware").unwrap(), bom.firmware);
    assert_eq!(
        card_prober(&r).card("part_number").unwrap(),
        capture::read().product_sku
    );
    let _ = std::fs::remove_dir_all(r);
}

/// The b1 bed host's files (EC2 c7i.16xlarge, Ubuntu 22.04: systemd under `/usr/lib/systemd/`), values from the
/// committed generic BOM `evidence/bom/generic-x86_64-c7i.16xlarge-dev/`.
fn b1_like(root: &Path) {
    put(root, "proc/sys/kernel/osrelease", b"6.8.0-1066-aws\n");
    put(
        root,
        "etc/os-release",
        b"NAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nID=ubuntu\nID_LIKE=debian\n",
    );
    put(
        root,
        "proc/mounts",
        b"cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate 0 0\n",
    );
    put(
        root,
        "proc/self/maps",
        b"7f00000-7f01000 r-xp 00000000 103:02 1 /usr/lib/x86_64-linux-gnu/libc.so.6\n",
    );
    put(
        root,
        "usr/lib/x86_64-linux-gnu/libc.so.6",
        b"\x7fELF\0GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3.11) stable release version 2.35.\n\0",
    );
    put(root, "usr/lib/systemd/libsystemd-shared-249.so", b"");
    put(
        root,
        "sys/devices/virtual/dmi/id/sys_vendor",
        b"Amazon EC2\n",
    );
    put(
        root,
        "sys/devices/virtual/dmi/id/product_name",
        b"c7i.16xlarge\n",
    );
    put(root, "proc/cpuinfo", B1_CPUINFO.as_bytes());
}

/// The first two processors of b1's `/proc/cpuinfo` (c7i, Intel Xeon Platinum 8488C), recorded verbatim on
/// 7 November 2026.
const B1_CPUINFO: &str = include_str!("../../tests/data/cpuinfo-b1-c7i-2cpu.txt");

/// fsp01's CPU flags as `lscpu` recorded them on 1 November 2026 (`evidence/runs/bf3-b3220-fsp01-bom-raw-20261101/
/// s2-lscpu.txt`): on arm64 `lscpu`'s `Flags` is the cpuinfo `Features` line.
const FSP01_FEATURES: &str = "fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc \
                              dcpop asimddp uscat ilrcpc flagm paca pacg";

/// The normaliser on b1's recorded cpuinfo: every kernel flag with a manifest name maps to it (`sse4_2` → `sse4.2`,
/// `pni` → `sse3`, `sha_ni` → `sha`), every other flag (`hypervisor`, `amx_tile`, `abm`, …) is dropped, and every
/// name fits the manifest's `cpu_features` item pattern.
#[test]
fn the_normaliser_maps_b1s_recorded_flags_to_manifest_names() {
    let got = normalise_cpu_features(B1_CPUINFO, CpuArch::X86_64);
    let want = [
        "adx",
        "aes",
        "avx",
        "avx2",
        "avx512bf16",
        "avx512bitalg",
        "avx512bw",
        "avx512cd",
        "avx512dq",
        "avx512f",
        "avx512fp16",
        "avx512ifma",
        "avx512vbmi",
        "avx512vbmi2",
        "avx512vl",
        "avx512vnni",
        "avx512vpopcntdq",
        "avxvnni",
        "bmi1",
        "bmi2",
        "cmpxchg16b",
        "f16c",
        "fma",
        "fxsr",
        "gfni",
        "movbe",
        "pclmulqdq",
        "popcnt",
        "rdrand",
        "rdseed",
        "sha",
        "sse",
        "sse2",
        "sse3",
        "sse4.1",
        "sse4.2",
        "ssse3",
        "vaes",
        "vpclmulqdq",
        "xsave",
        "xsavec",
        "xsaveopt",
        "xsaves",
    ];
    assert_eq!(got, want);
    // the manifest schema's item pattern ^[a-z0-9_+.-]{1,32}$, checked here without a regex dependency
    assert!(got.iter().all(|n| {
        (1..=32).contains(&n.len())
            && n.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_+.-".contains(&b))
    }));
    // an x86 cpuinfo read as aarch64 has no `Features` line: no features
    assert!(normalise_cpu_features(B1_CPUINFO, CpuArch::Aarch64).is_empty());
}

/// fsp01's recorded flags give every feature the fsp01 platform fixture lists, so the fixture's facts are what the
/// probe reports on that card; a Rust name that needs two hwcaps needs both.
#[test]
fn the_normaliser_maps_fsp01s_recorded_flags_to_the_fixture_features() {
    let cpuinfo = format!("processor\t: 0\nFeatures\t: {FSP01_FEATURES}\n");
    let got = normalise_cpu_features(&cpuinfo, CpuArch::Aarch64);
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../schemas/formats/fixtures/artifact/platform-fixture.json"
    ))
    .unwrap();
    let listed: Vec<&str> = fixture["cpu_features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(listed, ["aes", "crc", "lse", "neon", "sha2"]);
    for f in &listed {
        assert!(got.iter().any(|g| g == f), "{f} missing from {got:?}");
    }
    // aes without pmull, sha2 without sha1: neither Rust name
    let half = "processor\t: 0\nFeatures\t: fp asimd aes sha2\n";
    assert_eq!(normalise_cpu_features(half, CpuArch::Aarch64), ["neon"]);
}

/// Only flags every processor reports count; unknown flags are ignored; no flags line is no features; no cpuinfo is
/// no features, while an oversized one is a missing fact.
#[test]
fn cpu_features_are_the_flags_every_processor_reports() {
    let two = "processor\t: 0\nflags\t\t: sse4_2 avx2 aes made_up\n\nprocessor\t: 1\nflags\t\t: sse4_2 aes\n";
    assert_eq!(
        normalise_cpu_features(two, CpuArch::X86_64),
        ["aes", "sse4.2"]
    );
    assert!(normalise_cpu_features("processor\t: 0\n", CpuArch::X86_64).is_empty());
    let r = root("cpu-features");
    assert_eq!(injected(&r).cpu_features(), Ok(Vec::new()));
    put(&r, "proc/cpuinfo", &vec![b'x'; (4 << 20) + 1]);
    assert_eq!(injected(&r).cpu_features(), Err(ProbeError::Unreadable));
    let _ = std::fs::remove_dir_all(r);
}

/// The build's OWN `snapshot` follows the build's profile (PR-1b review HIGH: the bed tests that exercise the card path
/// through the binary compile only with `bed-probe-root`, which ci enables only together with `generic`). In a
/// `bluefield` build (ci's default test step) it probes and requires exactly the seven card facts; nothing else is
/// missing on the fsp01-like root, and no host fact is asked for.
#[cfg(not(feature = "generic"))]
#[test]
fn the_bluefield_build_snapshot_probes_and_requires_the_card_facts() {
    let r = root("build-bluefield");
    fsp01_like(&r);
    let e = super::probe::snapshot(&PlatformProber::uninjected_for_test(&r)).unwrap_err();
    let names: Vec<&str> = e.facts.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, CARD_NAMES, "{e}");
    assert!(e.facts.iter().all(|(_, why)| *why == ProbeError::Absent));
    let _ = std::fs::remove_dir_all(r);
}

/// The same in a `generic` build (ci's `--all-features` step): the build's own `snapshot` is the host one, reads the
/// host facts and asks for no card fact.
#[cfg(feature = "generic")]
#[test]
fn the_generic_build_snapshot_reads_the_host_facts_and_no_card_facts() {
    let r = root("build-generic");
    b1_like(&r);
    let s = super::probe::snapshot(&PlatformProber::uninjected_for_test(&r)).unwrap();
    assert_eq!(s.deployment_profile, DeploymentProfile::GenericHost);
    assert_eq!(s.instance_type.as_deref(), Some("c7i.16xlarge"));
    assert_eq!((s.card_psid.as_str(), s.doca.as_deref()), ("", None));
    let _ = std::fs::remove_dir_all(r);
}

/// Ubuntu 22.04 keeps `libsystemd-shared` in `/usr/lib/systemd/`: found there, one version across both directories,
/// two distinct versions ambiguous, neither directory absent.
#[test]
fn systemd_is_read_from_usr_lib_systemd_too() {
    let r = root("sd22");
    assert_eq!(injected(&r).systemd(), Err(ProbeError::Absent));
    put(&r, "usr/lib/systemd/libsystemd-shared-249.so", b"");
    assert_eq!(injected(&r).systemd().unwrap(), "249");
    put(
        &r,
        &format!("{}/libsystemd-shared-249.so", multiarch_systemd()),
        b"",
    );
    assert_eq!(injected(&r).systemd().unwrap(), "249", "same version twice");
    put(
        &r,
        &format!("{}/libsystemd-shared-255.so", multiarch_systemd()),
        b"",
    );
    assert_eq!(injected(&r).systemd(), Err(ProbeError::Ambiguous));
    let _ = std::fs::remove_dir_all(r);
}

/// The instance type is the DMI product name only on an EC2 vendor; no DMI or another vendor is none; an EC2 vendor
/// without a product name is unreadable, never none.
#[test]
fn the_instance_type_is_read_only_on_ec2() {
    let r = root("dmi");
    assert_eq!(injected(&r).instance_type(), Ok(None), "no DMI");
    put(&r, "sys/devices/virtual/dmi/id/sys_vendor", b"Amazon EC2\n");
    assert_eq!(injected(&r).instance_type(), Err(ProbeError::Unreadable));
    put(
        &r,
        "sys/devices/virtual/dmi/id/product_name",
        b"c7i.16xlarge\n",
    );
    assert_eq!(
        injected(&r).instance_type().unwrap().as_deref(),
        Some("c7i.16xlarge")
    );
    put(&r, "sys/devices/virtual/dmi/id/sys_vendor", b"Dell Inc.\n");
    assert_eq!(
        injected(&r).instance_type(),
        Ok(None),
        "a server model is not an instance type"
    );
    let _ = std::fs::remove_dir_all(r);
}

/// The CPU model is the one distinct `model name`; none reported is none; two distinct are ambiguous; no cpuinfo is
/// absent (a missing fact, not none).
#[test]
fn the_cpu_model_needs_one_distinct_model_name() {
    let r = root("cpu");
    assert_eq!(injected(&r).cpu_model(), Err(ProbeError::Absent));
    put(&r, "proc/cpuinfo", b"processor\t: 0\nBogoMIPS\t: 50.00\n");
    assert_eq!(injected(&r).cpu_model(), Ok(None), "an Arm cpuinfo");
    put(
        &r,
        "proc/cpuinfo",
        b"model name\t: Intel(R) Xeon(R) Platinum 8488C\nmodel name\t: Intel(R) Xeon(R) Platinum 8488C\n",
    );
    assert_eq!(
        injected(&r).cpu_model().unwrap().as_deref(),
        Some("Intel(R) Xeon(R) Platinum 8488C")
    );
    put(
        &r,
        "proc/cpuinfo",
        b"model name\t: Intel(R) Xeon(R) Platinum 8488C\nmodel name\t: AMD EPYC 9R14\n",
    );
    assert_eq!(injected(&r).cpu_model(), Err(ProbeError::Ambiguous));
    let _ = std::fs::remove_dir_all(r);
}

/// A `generic-host` snapshot (OD-DEP-32 (a)): the host facts are read, the card facts are not probed and stay empty
/// (no card-facts file is consulted, even injected); an empty root names the OS facts and the CPU model as missing,
/// never a card fact.
#[test]
fn the_generic_snapshot_reads_host_facts_and_no_card_facts() {
    let r = root("generic");
    b1_like(&r);
    let s = snapshot_for(&injected(&r), DeploymentProfile::GenericHost).unwrap();
    assert_eq!(
        s.host_class.as_deref(),
        Some(format!("generic-{}-nvme", std::env::consts::ARCH)).as_deref()
    );
    assert_eq!(s.instance_type.as_deref(), Some("c7i.16xlarge"));
    assert_eq!(
        s.cpu_model.as_deref(),
        Some("Intel(R) Xeon(R) Platinum 8488C")
    );
    if std::env::consts::ARCH == "x86_64" {
        assert!(
            s.cpu_features.iter().any(|f| f == "sse4.2"),
            "{:?}",
            s.cpu_features
        );
    }
    assert_eq!(
        (s.kernel.as_str(), s.glibc.as_str(), s.systemd.as_str()),
        ("6.8.0-1066-aws", "2.35", "249")
    );
    assert_eq!(
        (
            s.card_part_number.as_str(),
            s.card_psid.as_str(),
            s.bsp.as_str(),
            s.firmware.as_str(),
            s.doca.as_deref()
        ),
        ("", "", "", "", None)
    );
    let _ = std::fs::remove_dir_all(r);

    let empty = root("generic-empty");
    let e = snapshot_for(&injected(&empty), DeploymentProfile::GenericHost).unwrap_err();
    let names: Vec<&str> = e.facts.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names,
        [
            "os",
            "os.kernel",
            "os.glibc",
            "os.systemd",
            "os.cgroup_mode",
            "host.cpu_model"
        ]
    );
    let _ = std::fs::remove_dir_all(empty);
}
