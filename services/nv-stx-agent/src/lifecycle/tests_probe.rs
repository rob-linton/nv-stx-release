//! WP-D0-04 task 2: each probe over fixture files under a temp root, the string forms the fsp01 BOM records, the
//! test-only card-facts file of the sealed `bed-probe-root` feature (its DENY half: the same root without the
//! injection bit), and the snapshot's all-missing-named refusal (fail closed, never a default, never an empty fact).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_package::DeploymentProfile;

use super::facts::ProbeSnapshot;
use super::probe::{MissingFacts, PlatformProber, ProbeError, snapshot_for};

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

/// The fsp01 card's OS-level files (values from the r2 BOM; layout of Ubuntu 24.04).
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

/// The r2 BOM's card facts in the test-only card-facts grammar (values from the BOM, read by [`oracle`]).
fn card_facts_text(b: &oracle::Bom) -> String {
    format!(
        "part_number={}\npsid={}\ngeneration={}\nexecution_mode={}\nfirmware={}\nbsp={}\ndoca={}\n",
        b.part_number, b.psid, b.generation, b.execution_mode, b.firmware, b.bsp, b.doca
    )
}

/// The BOM strings the probes must reproduce, read from the committed r2 record by plain text search (independent of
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
                .join("../../evidence/bom/bf3-b3220-fsp01-dev-r2/bom.json.raw"),
        )
        .unwrap_or_else(|e| panic!("harness: the fsp01 r2 BOM is not readable (NO DATA): {e}"));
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
    // the oracle is the r2 BOM's recorded strings (bom.json.raw), never the probe code
    let bom = oracle::read();
    assert_eq!(p.kernel().unwrap(), bom.kernel);
    assert_eq!(bom.kernel, "6.8.0-1030-bluefield", "harness: r2 BOM kernel");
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

/// The XO's fail-closed rule: the card facts have no ruled production source, so on a host with every OS fact readable
/// the snapshot still refuses, naming ALL the card facts at once; on an empty root every fact is named. Never a
/// default. `cpu_features` is not probed in this version and so is never named.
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
    let _ = std::fs::remove_dir_all(empty);

    // the production prober is the same code over `/`: its card facts are absent on any host
    let prod = snapshot(&PlatformProber::production()).unwrap_err();
    assert!(
        prod.facts
            .iter()
            .any(|(n, why)| *n == "card.psid" && *why == ProbeError::Absent),
        "{prod}"
    );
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
    assert!(s.cpu_features.is_empty(), "not probed in this version");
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
    let cpu = "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Platinum 8488C\n\n\
               processor\t: 1\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Platinum 8488C\n";
    put(root, "proc/cpuinfo", cpu.as_bytes());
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
