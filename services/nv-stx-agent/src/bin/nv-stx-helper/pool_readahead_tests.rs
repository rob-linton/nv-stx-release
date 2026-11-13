//! q121 `nv-stx-helper pool-readahead`, run unprivileged against a temporary root: a fake `proc/<pid>/mountinfo`, a
//! fake `sys/dev/block` and `sys/devices` tree, and a storage effective config. The pool directories are real
//! directories of the temporary root, so their mount ID is the real one of its filesystem; the fake mountinfo names
//! that ID at the configured mount points.
//!
//! **Oracle.** Each disk's `queue/read_ahead_kb` file, read back from the filesystem after the run: a refused or
//! unconfigured disk keeps the value the fixture wrote, an allowed one holds 4096. Every DENY asserts its reason and
//! that no disk changed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use rustix::fs::{AtFlags, Mode, OFlags, StatxFlags, statx};
use serde_json::{Map, Value, json};

use super::{
    Host, Outcome, PoolResult, READ_AHEAD_KB, Refusal, STORAGE_CONFIG, STORAGE_CONFIG_DIR,
    agent_uid, exit_of, run,
};
use crate::{EX_CONFIG, EX_SOFTWARE};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// The fake id of every OS mount line (never a real mount ID of the test's filesystem).
const OS_ID: u64 = 4_000_000_001;

/// The fixture's disks: name, `maj:min`, sysfs node below `sys/`, and whether it is a partition.
const NODES: [(&str, &str, &str, bool); 9] = [
    ("nvme0n1", "259:0", "devices/pci0/nvme/nvme0/nvme0n1", false),
    (
        "nvme0n1p1",
        "259:1",
        "devices/pci0/nvme/nvme0/nvme0n1/nvme0n1p1",
        true,
    ),
    ("nvme1n1", "259:2", "devices/pci0/nvme/nvme1/nvme1n1", false),
    ("nvme2n1", "259:3", "devices/pci0/nvme/nvme2/nvme2n1", false),
    (
        "nvme3n1p1",
        "259:4",
        "devices/pci0/nvme/nvme3/nvme3n1/nvme3n1p1",
        true,
    ),
    ("nvme3n1", "259:5", "devices/pci0/nvme/nvme3/nvme3n1", false),
    ("loop0", "7:0", "devices/virtual/block/loop0", false),
    ("dm-1", "253:1", "devices/virtual/block/dm-1", false),
    (
        "nvme4n1",
        "259:6",
        "devices/virtual/nvme-subsystem/nvme-subsys4/nvme4n1",
        false,
    ),
];

/// A temporary root, removed on drop.
struct Fx {
    path: PathBuf,
    pid: u32,
    /// mountinfo lines beyond the root's
    lines: Vec<String>,
    root_dev: String,
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn mkdirs(p: &Path) {
    std::fs::create_dir_all(p).unwrap();
}

fn write(p: &Path, bytes: &[u8], mode: u32) {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(p, bytes).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The storage effective config bytes with `pools`, as storage's renderer writes them (canonical, with digest).
fn config(pools: &[&str]) -> Vec<u8> {
    let mut env = Map::new();
    env.insert("schema".into(), json!(nv_stx_config::effective::SCHEMA));
    env.insert("role".into(), json!("storage"));
    env.insert("generation".into(), json!("4"));
    env.insert("release".into(), json!("ab".repeat(32)));
    env.insert("preset".into(), json!("bed-1"));
    env.insert("provenance".into(), json!({}));
    env.insert(
        "values".into(),
        json!({ "pools": pools, "metadata": { "pd_endpoints": ["127.0.0.1:2379"] } }),
    );
    let digest = nv_stx_config::effective::digest_of(&env).unwrap();
    env.insert("digest".into(), json!(digest));
    nv_stx_config::effective::canonical(&Value::Object(env)).unwrap()
}

impl Fx {
    /// The disks, `/` on `nvme0n1p1`, and the config listing `pools` (0644).
    fn new(name: &str, pools: &[&str]) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("nvstx-pra-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        mkdirs(&path);
        for (_, dev, node, part) in NODES {
            let d = path.join("sys").join(node);
            mkdirs(&d);
            if part {
                write(&d.join("partition"), b"1\n", 0o644);
            } else {
                write(&d.join("queue/read_ahead_kb"), b"128\n", 0o644);
            }
            mkdirs(&path.join("sys/dev/block"));
            symlink(
                format!("../../{node}"),
                path.join("sys/dev/block").join(dev),
            )
            .unwrap();
        }
        // dm-1 is stacked on nvme3n1p1
        mkdirs(&path.join("sys/devices/virtual/block/dm-1/slaves"));
        symlink(
            "../../../../pci0/nvme/nvme3/nvme3n1/nvme3n1p1",
            path.join("sys/devices/virtual/block/dm-1/slaves/nvme3n1p1"),
        )
        .unwrap();
        let fx = Self {
            path,
            pid: 4242,
            lines: Vec::new(),
            root_dev: "259:1".into(),
        };
        write(&fx.p(STORAGE_CONFIG), &config(pools), 0o644);
        fx
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.path.join(rel.trim_start_matches('/'))
    }

    /// A real directory at `point`, mounted (in the fake mountinfo) from `dev`.
    fn pool(&mut self, point: &str, dev: &str) {
        let d = self.p(point);
        mkdirs(&d);
        let id = mnt_id(&d);
        self.lines.push(format!(
            "{id} 1 {dev} / {point} rw,relatime - xfs /dev/x rw"
        ));
    }

    fn mountinfo(&self) {
        let mut text = format!("{OS_ID} 0 {} / / rw - ext4 /dev/root rw\n", self.root_dev);
        for l in &self.lines {
            text.push_str(l);
            text.push('\n');
        }
        write(
            &self.p(&format!("proc/{}/mountinfo", self.pid)),
            text.as_bytes(),
            0o644,
        );
    }

    fn owner(&self) -> u32 {
        std::fs::metadata(&self.path).unwrap().uid()
    }

    fn root_fd(&self) -> OwnedFd {
        rustix::fs::open(
            &self.path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    fn host(&self, root_uid: u32, writes: bool) -> Host {
        self.host_agent(root_uid, None, writes)
    }

    fn host_agent(&self, root_uid: u32, agent_uid: Option<u32>, writes: bool) -> Host {
        self.mountinfo();
        Host::at(self.root_fd(), self.pid, root_uid, agent_uid, writes)
    }

    fn run(&self, writes: bool) -> Result<Vec<PoolResult>, Refusal> {
        run(&self.host(self.owner(), writes))
    }

    /// Every disk's `read_ahead_kb`, by name.
    fn kbs(&self) -> Vec<(&'static str, u32)> {
        NODES
            .iter()
            .filter(|(_, _, _, part)| !part)
            .map(|(name, _, node, _)| {
                let v = std::fs::read_to_string(
                    self.path.join("sys").join(node).join("queue/read_ahead_kb"),
                )
                .unwrap();
                (*name, v.trim().parse().unwrap())
            })
            .collect()
    }

    /// Asserts every disk holds 128 except `set`, which holds 4096.
    fn assert_only(&self, set: &[&str]) {
        for (name, kb) in self.kbs() {
            let want = if set.contains(&name) {
                READ_AHEAD_KB
            } else {
                128
            };
            assert_eq!(kb, want, "{name}");
        }
    }
}

fn mnt_id(p: &Path) -> u64 {
    let st = statx(rustix::fs::CWD, p, AtFlags::empty(), StatxFlags::MNT_ID).unwrap();
    assert_ne!(
        st.stx_mask & StatxFlags::MNT_ID.bits(),
        0,
        "harness: the kernel reports STATX_MNT_ID"
    );
    st.stx_mnt_id
}

fn refused(r: &Result<Vec<PoolResult>, Refusal>, pool: &str) -> &'static str {
    let pools = r.as_ref().unwrap();
    match pools.iter().find(|p| p.pool == pool).map(|p| &p.outcome) {
        Some(&Outcome::Refused { reason }) => reason,
        other => panic!("{pool}: {other:?}"),
    }
}

/// ALLOW (x86_64): a whole configured pool disk is set to 4096 and read back; the unconfigured disks and the OS disk
/// keep their value. A multipath NVMe namespace (under `devices/virtual/nvme-subsystem`) is a disk too.
#[test]
fn q121_a_configured_pool_disk_is_set_to_4096_and_read_back() {
    let mut fx = Fx::new("allow", &["/srv/pools/p0", "/srv/pools/p1"]);
    fx.pool("/srv/pools/p0", "259:2");
    fx.pool("/srv/pools/p1", "259:6");
    let r = fx.run(true);
    assert_eq!(
        r.as_ref().unwrap(),
        &vec![
            PoolResult {
                pool: "/srv/pools/p0".into(),
                outcome: Outcome::Set {
                    disk: "nvme1n1".into(),
                    before: 128,
                    after: READ_AHEAD_KB
                },
            },
            PoolResult {
                pool: "/srv/pools/p1".into(),
                outcome: Outcome::Set {
                    disk: "nvme4n1".into(),
                    before: 128,
                    after: READ_AHEAD_KB
                },
            },
        ]
    );
    fx.assert_only(&["nvme1n1", "nvme4n1"]);
    assert_eq!(exit_of(&r), 0);
    // a second run finds them set and writes nothing
    let again = fx.run(true);
    assert!(matches!(
        &again.as_ref().unwrap()[0].outcome,
        Outcome::Unchanged {
            value: READ_AHEAD_KB,
            ..
        }
    ));
    assert_eq!(exit_of(&again), 0);
}

/// PRESERVE (not x86_64): the same pool is resolved and checked, and its value logged unchanged.
#[test]
fn q121_off_x86_the_pool_disk_is_left_unchanged() {
    let mut fx = Fx::new("arm", &["/srv/pools/p0"]);
    fx.pool("/srv/pools/p0", "259:2");
    let r = fx.run(false);
    assert_eq!(
        r.as_ref().unwrap()[0].outcome,
        Outcome::Unchanged {
            disk: "nvme1n1".into(),
            value: 128
        }
    );
    fx.assert_only(&[]);
    assert_eq!(exit_of(&r), 0);
}

/// DENY: the OS disk (the parent of the root's partition, or the disk under a stacked root), a partition, a stacked
/// device, a virtual device, a device with no block node, a path that is not a mount point, a symlinked path and a
/// path not in storage's normalised form are each refused, and no disk changes. A refused pool beside an allowed one
/// does not stop the allowed one.
#[test]
fn q121_every_disk_that_is_not_a_whole_configured_pool_disk_is_refused() {
    for (dev, reason) in [
        ("259:0", "os-disk"),
        ("259:4", "partition"),
        ("253:1", "stacked"),
        ("7:0", "virtual"),
        ("0:42", "not-a-block-device"),
    ] {
        let mut fx = Fx::new("deny-dev", &["/srv/pools/p0"]);
        fx.pool("/srv/pools/p0", dev);
        let r = fx.run(true);
        assert_eq!(refused(&r, "/srv/pools/p0"), reason, "{dev}");
        fx.assert_only(&[]);
        assert_eq!(exit_of(&r), EX_CONFIG, "{dev}");
    }

    // the root on dm-1, stacked on nvme3n1p1: nvme3n1 is an OS disk
    let mut fx = Fx::new("deny-stacked-root", &["/srv/pools/p0"]);
    fx.root_dev = "253:1".into();
    fx.pool("/srv/pools/p0", "259:5");
    assert_eq!(refused(&fx.run(true), "/srv/pools/p0"), "os-disk");
    fx.assert_only(&[]);

    // not a mount point: the directory exists, but no mountinfo entry names it
    let mut fx = Fx::new("deny-mountpoint", &["/srv/pools/p0", "/srv/pools/p1"]);
    mkdirs(&fx.p("/srv/pools/p0"));
    fx.pool("/srv/pools/p1", "259:3");
    let r = fx.run(true);
    assert_eq!(refused(&r, "/srv/pools/p0"), "not-a-mount-point");
    // PRESERVE: the other pool is still set
    fx.assert_only(&["nvme2n1"]);
    assert_eq!(exit_of(&r), EX_CONFIG);

    // a symlink as the last component, and as a middle one, even to a real mounted pool
    let mut fx = Fx::new("deny-symlink", &["/srv/pools/link", "/srv/plink/p0"]);
    fx.pool("/srv/pools/p0", "259:2");
    symlink("p0", fx.p("/srv/pools/link")).unwrap();
    symlink("pools", fx.p("/srv/plink")).unwrap();
    fx.lines.push(format!(
        "{} 1 259:2 / /srv/pools/link rw - xfs /dev/x rw",
        mnt_id(&fx.p("/srv/pools/p0"))
    ));
    fx.lines.push(format!(
        "{} 1 259:2 / /srv/plink/p0 rw - xfs /dev/x rw",
        mnt_id(&fx.p("/srv/pools/p0"))
    ));
    let r = fx.run(true);
    assert_eq!(refused(&r, "/srv/pools/link"), "symlink-or-escape");
    assert_eq!(refused(&r, "/srv/plink/p0"), "symlink-or-escape");
    fx.assert_only(&[]);

    // paths not in storage's form
    for bad in [
        "srv/pools/p0",
        "/srv/pools/p0/",
        "/srv/pools/../pools/p0",
        "/srv//pools/p0",
        "/",
    ] {
        let mut fx = Fx::new("deny-path", &[bad]);
        fx.pool("/srv/pools/p0", "259:2");
        assert_eq!(refused(&fx.run(true), bad), "path", "{bad}");
        fx.assert_only(&[]);
    }

    // two pools on one disk: the second is refused
    let mut fx = Fx::new("deny-dup", &["/srv/pools/p0", "/srv/pools/p1"]);
    fx.pool("/srv/pools/p0", "259:2");
    fx.pool("/srv/pools/p1", "259:2");
    let r = fx.run(true);
    assert_eq!(refused(&r, "/srv/pools/p1"), "duplicate-disk");
    fx.assert_only(&["nvme1n1"]);
}

/// The SEAM-19 §3.9 layout: `services/storage/` 0750, `effective-7.json` 0440 and `current.json` linked to it.
fn documented_layout(fx: &Fx) {
    let cfg = fx.p(STORAGE_CONFIG);
    std::fs::rename(&cfg, cfg.with_file_name("effective-7.json")).unwrap();
    std::fs::set_permissions(
        cfg.with_file_name("effective-7.json"),
        std::fs::Permissions::from_mode(0o440),
    )
    .unwrap();
    symlink("effective-7.json", &cfg).unwrap();
    std::fs::set_permissions(
        fx.p(STORAGE_CONFIG_DIR),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
}

/// ALLOW (XO ruling (a), 13 November 2026): the documented layout, written by `nvstx-agent` (the directory and the
/// 0440 file owned by the agent's uid, the host's root another uid), is trusted: the readahead applies and reads back.
/// The same layout owned by root is trusted too.
#[test]
fn q121_the_agent_written_layout_with_its_current_link_is_trusted() {
    let mut fx = Fx::new("layout-agent", &["/srv/pools/p0"]);
    fx.pool("/srv/pools/p0", "259:2");
    documented_layout(&fx);
    let agent = fx.owner();
    let r = run(&fx.host_agent(agent.wrapping_add(1), Some(agent), true));
    assert_eq!(
        r.as_ref().unwrap()[0].outcome,
        Outcome::Set {
            disk: "nvme1n1".into(),
            before: 128,
            after: READ_AHEAD_KB
        }
    );
    fx.assert_only(&["nvme1n1"]);
    assert_eq!(exit_of(&r), 0);

    let mut fx = Fx::new("layout-root", &["/srv/pools/p0"]);
    fx.pool("/srv/pools/p0", "259:2");
    documented_layout(&fx);
    assert_eq!(exit_of(&fx.run(true)), 0);
    fx.assert_only(&["nvme1n1"]);
}

/// `nvstx-agent`'s uid is read from `etc/passwd` only if that file is root's and names the account once with a
/// non-zero uid; anything else trusts root alone.
#[test]
fn q121_the_agent_uid_comes_only_from_a_roots_passwd() {
    let fx = Fx::new("passwd", &["/srv/pools/p0"]);
    let me = fx.owner();
    let line = "nvstx-agent:x:991:991::/var/lib/nv-stx:/usr/sbin/nologin\n";
    let root_line = "root:x:0:0:root:/root:/bin/bash\n";
    write(
        &fx.p("etc/passwd"),
        format!("{root_line}{line}").as_bytes(),
        0o644,
    );
    assert_eq!(agent_uid(&fx.root_fd(), me), Some(991));
    // not root's: another owner, or group- or other-writable
    assert_eq!(agent_uid(&fx.root_fd(), me.wrapping_add(1)), None);
    for mode in [0o664, 0o646] {
        std::fs::set_permissions(fx.p("etc/passwd"), std::fs::Permissions::from_mode(mode))
            .unwrap();
        assert_eq!(agent_uid(&fx.root_fd(), me), None, "{mode:o}");
    }
    // the account twice, or at uid 0, or absent
    for text in [
        format!("{root_line}{line}{line}"),
        format!("{root_line}nvstx-agent:x:0:0::/var/lib/nv-stx:/usr/sbin/nologin\n"),
        root_line.to_owned(),
    ] {
        write(&fx.p("etc/passwd"), text.as_bytes(), 0o644);
        assert_eq!(agent_uid(&fx.root_fd(), me), None, "{text}");
    }
}

/// DENY (XO conditions, 13 November 2026): the storage config is trusted only if root or `nvstx-agent` alone could
/// have written it. A foreign owner, a group- or world-writable file, an other-writable directory, a symlinked
/// directory, a `current.json` link out of the directory or to a name other than `effective-<digits>.json`, a second
/// link, a missing file and an invalid one each refuse the whole run, and no disk changes. PRESERVE: the same fixture
/// with a root-owned 0644 file sets the pool.
#[test]
fn q121_a_storage_config_that_is_not_roots_refuses_the_run() {
    let fresh = || {
        let mut fx = Fx::new("cfg", &["/srv/pools/p0"]);
        fx.pool("/srv/pools/p0", "259:2");
        fx
    };
    let reason = |r: Result<Vec<PoolResult>, Refusal>| {
        assert_eq!(exit_of(&r), EX_CONFIG);
        r.unwrap_err().reason
    };

    // a foreign owner: neither the host's root nor the agent owns the directory or the file
    for agent in [None, Some(fresh().owner().wrapping_add(2))] {
        let fx = fresh();
        let r = run(&fx.host_agent(fx.owner().wrapping_add(1), agent, true));
        assert_eq!(reason(r), "config-dir-owner", "{agent:?}");
        fx.assert_only(&[]);
        // the documented layout owned by a foreign uid is refused the same way
        documented_layout(&fx);
        let r = run(&fx.host_agent(fx.owner().wrapping_add(1), agent, true));
        assert_eq!(reason(r), "config-dir-owner", "{agent:?}");
        fx.assert_only(&[]);
    }

    for mode in [0o664, 0o646, 0o666] {
        let fx = fresh();
        std::fs::set_permissions(fx.p(STORAGE_CONFIG), std::fs::Permissions::from_mode(mode))
            .unwrap();
        assert_eq!(reason(fx.run(true)), "config-writable", "{mode:o}");
        fx.assert_only(&[]);
    }

    // an other-writable directory (a group-writable one is the layout's group, nvstx-storage, and is not refused)
    let fx = fresh();
    std::fs::set_permissions(
        fx.p(STORAGE_CONFIG_DIR),
        std::fs::Permissions::from_mode(0o757),
    )
    .unwrap();
    assert_eq!(reason(fx.run(true)), "config-dir-writable");
    fx.assert_only(&[]);

    // a symlinked directory
    let fx = fresh();
    let dir = fx.p(STORAGE_CONFIG_DIR);
    std::fs::rename(&dir, dir.with_file_name("storage-real")).unwrap();
    symlink("storage-real", &dir).unwrap();
    assert_eq!(reason(fx.run(true)), "config-symlink");
    fx.assert_only(&[]);

    // current.json linked to a non-effective name, out of the directory, or to an effective name that is a link
    for (target, why) in [
        ("real.json", "config-link-target"),
        ("../storage-other/effective-7.json", "config-link-target"),
        (
            "/var/lib/nv-stx/services/storage/effective-7.json",
            "config-link-target",
        ),
        ("effective-7.json.bak", "config-link-target"),
        ("effective-.json", "config-link-target"),
        ("effective-8.json", "config-symlink"),
    ] {
        let fx = fresh();
        let cfg = fx.p(STORAGE_CONFIG);
        std::fs::rename(&cfg, cfg.with_file_name("effective-7.json")).unwrap();
        symlink("effective-7.json", cfg.with_file_name("effective-8.json")).unwrap();
        symlink(target, &cfg).unwrap();
        assert_eq!(reason(fx.run(true)), why, "{target}");
        fx.assert_only(&[]);
    }

    // a link to a missing generation
    let fx = fresh();
    let cfg = fx.p(STORAGE_CONFIG);
    std::fs::remove_file(&cfg).unwrap();
    symlink("effective-9.json", &cfg).unwrap();
    assert_eq!(reason(fx.run(true)), "config-missing");
    fx.assert_only(&[]);

    let fx = fresh();
    std::fs::remove_file(fx.p(STORAGE_CONFIG)).unwrap();
    assert_eq!(reason(fx.run(true)), "config-missing");

    // a config that is not a canonical storage effective config
    let fx = fresh();
    write(
        &fx.p(STORAGE_CONFIG),
        br#"{"pools":["/srv/pools/p0"]}"#,
        0o644,
    );
    assert_eq!(reason(fx.run(true)), "config-invalid");
    fx.assert_only(&[]);

    // PRESERVE
    let fx = fresh();
    assert_eq!(exit_of(&fx.run(true)), 0);
    fx.assert_only(&["nvme1n1"]);
}

/// DENY: an OS mount whose disk cannot be resolved (here `/` on a device with no block node) refuses the whole run
/// before any write: fail closed, as CP-014's discovery does.
#[test]
fn q121_an_unresolvable_os_mount_refuses_the_run() {
    let mut fx = Fx::new("os-unresolved", &["/srv/pools/p0"]);
    fx.root_dev = "0:25".into();
    fx.pool("/srv/pools/p0", "259:2");
    let r = fx.run(true);
    assert_eq!(r.as_ref().unwrap_err().reason, "os-disk-unresolved");
    fx.assert_only(&[]);
    assert_eq!(exit_of(&r), EX_CONFIG);
}

/// A write that does not take (the value read back is not 4096) is a failure, exit 70, never reported as set.
#[test]
fn q121_a_readback_other_than_4096_exits_70() {
    let r = Ok(vec![PoolResult {
        pool: "/srv/pools/p0".into(),
        outcome: Outcome::Set {
            disk: "nvme1n1".into(),
            before: 128,
            after: 2048,
        },
    }]);
    assert_eq!(exit_of(&r), EX_SOFTWARE);
}
