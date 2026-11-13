//! `nv-stx-helper pool-readahead` (q121, XO GO of 13 November 2026): the block-layer readahead of the storage pools'
//! data disks, run as root by the storage unit's `ExecStartPre=-+` before each storage start.
//!
//! The rwx3 GET A/B (`evidence/runs/rwx3-get-readahead-ab-20261113/`) measured `read_ahead_kb` = 4096 on the pool
//! drives faster for x86_64 GETs; arm64 takes the reader's file advice instead (storage's `data_read_advice`). So on an
//! x86_64 build this verb sets each configured pool disk's `queue/read_ahead_kb` to [`READ_AHEAD_KB`], reads it back
//! and logs the value before and after; on any other architecture it resolves and checks the same disks and logs
//! their value unchanged.
//!
//! It takes no argument: no path and no value reaches a root process from the caller (§3.6 helper rules). The disks
//! come only from the storage effective config's `pools` ([`STORAGE_CONFIG`]), and only after the SEAM-19 §3.9 layout
//! is proved written by root or `nvstx-agent` alone (XO ruling (a), 13 November 2026): the directory owned by one of
//! them and not other-writable; `current.json` a regular file or exactly one link to a sibling `effective-<digits>.json`;
//! that file regular, owned by one of them, writable by no group and no other, opened with no symlink in any component.
//! Each pool must be exactly a mount point (the mount ID of the opened directory names a mountinfo entry with that
//! mount point), and its device must be a whole disk: a partition, a stacked device (`slaves/`), a
//! `devices/virtual` device (except a native-multipath NVMe namespace) and any disk behind an OS mount ([`OS_MOUNTS`]) are refused, the same rules as CP-014's
//! discovery (SEAM-04 §3.2 step 3), written here because the helper links no provider (SEAM-01 §3.6 `[artifacts]`).
//! If an OS mount's disk cannot be resolved, nothing is changed (fail closed).
//!
//! Every outcome is one stderr line, which journald files under the storage unit (no tracing subscriber is installed
//! in the helper yet), plus its `tracing` event. The unit's `-` prefix keeps a refusal from blocking the storage start:
//! this is a performance setting, never a precondition of data service.
//!
//! SEAM-19 §3.6: this is the piece of pool start that the helper's `MountPool` verb folds in when it is built.

use std::io::Write;
use std::os::fd::OwnedFd;

use nv_stx_config::core_layout::AGENT_ACCOUNT;
use nv_stx_config::effective::{EffectiveConfig, MAX_FILE_BYTES};
use rustix::fs::{
    AtFlags, Dir, Mode, OFlags, ResolveFlags, StatxFlags, openat2, readlinkat, statx,
};
use rustix::io::Errno;
use serde::Deserialize;

use crate::fsview::{self, Kind};
use crate::prepare::stderr_line;
use crate::{EX_CONFIG, EX_SOFTWARE};

/// The storage effective config's directory, relative to the root descriptor (SEAM-19 §3.9).
pub(crate) const STORAGE_CONFIG_DIR: &str = "var/lib/nv-stx/services/storage";

/// The storage unit's `--config` name in that directory (SEAM-19 §3.5): a file, or a link to `effective-<gen>.json`.
pub(crate) const CURRENT: &str = "current.json";

/// The storage effective config, relative to the root descriptor (SEAM-19 §3.5: the storage unit's `--config`).
pub(crate) const STORAGE_CONFIG: &str = "var/lib/nv-stx/services/storage/current.json";

/// The most bytes of `/etc/passwd` read.
const MAX_PASSWD: u64 = 1 << 20;

/// The readahead an x86_64 build sets on every pool disk, in KiB.
pub(crate) const READ_AHEAD_KB: u32 = 4096;

/// The OS mounts whose disks are never touched (SEAM-04 §3.2: the OS disk is the disk behind these).
pub(crate) const OS_MOUNTS: [&str; 5] = ["/", "/boot", "/boot/efi", "/var", "/var/lib/nv-stx"];

/// The most pools a storage config lists (storage's own bound).
const MAX_POOLS: usize = 16;

/// The most bytes of mountinfo read.
const MAX_MOUNTINFO: u64 = 4 << 20;

/// The sysfs directory of block devices by number.
const SYS_DEV_BLOCK: &str = "sys/dev/block";

/// Where a native-multipath NVMe namespace's node lives.
const NVME_SUBSYSTEM: &str = "sys/devices/virtual/nvme-subsystem/";

/// The storage config's one key this verb reads; every other key is storage's and ignored here.
#[derive(Deserialize)]
struct PoolRows {
    pools: Vec<String>,
}

/// The host the verb runs on: production is `/`, root uid 0, `nvstx-agent`'s uid from `/etc/passwd`, and writes on
/// x86_64 only.
pub(crate) struct Host {
    root: OwnedFd,
    pid: u32,
    root_uid: u32,
    /// `nvstx-agent`'s uid, the other owner the config may have; `None` trusts root alone.
    agent_uid: Option<u32>,
    writes: bool,
}

impl Host {
    /// The real host.
    pub(crate) fn system() -> Result<Self, Errno> {
        let root = rustix::fs::open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let agent_uid = agent_uid(&root, 0);
        Ok(Self {
            root,
            pid: std::process::id(),
            root_uid: 0,
            agent_uid,
            writes: cfg!(target_arch = "x86_64"),
        })
    }

    /// A host beneath `root` (tests): `pid` names its `proc/<pid>/mountinfo`, `root_uid` and `agent_uid` the owners
    /// the config may have, `writes` whether the readahead is set.
    #[cfg(test)]
    pub(crate) fn at(
        root: OwnedFd,
        pid: u32,
        root_uid: u32,
        agent_uid: Option<u32>,
        writes: bool,
    ) -> Self {
        Self {
            root,
            pid,
            root_uid,
            agent_uid,
            writes,
        }
    }
}

/// `nvstx-agent`'s uid from `etc/passwd` beneath `root`, only if that file is root's (owned by `root_uid`, writable by
/// no group or other) and the account is not uid 0; otherwise `None`, so only a root-owned config is trusted.
pub(crate) fn agent_uid(root: &OwnedFd, root_uid: u32) -> Option<u32> {
    let fd = fsview::open_file(root, "etc/passwd").ok()?;
    let m = fsview::meta(&fd).ok()?;
    if m.kind != Kind::Regular || m.uid != root_uid || m.group_writable() || m.other_writable() {
        return None;
    }
    let text = String::from_utf8(fsview::read_bounded(fd, MAX_PASSWD).ok()?).ok()?;
    let entries = crate::accounts::parse_passwd(&text).ok()?;
    let mut agents = entries.iter().filter(|e| e.name == AGENT_ACCOUNT);
    match (agents.next(), agents.next()) {
        (Some(e), None) if e.uid != 0 => Some(e.uid),
        _ => None,
    }
}

/// A refusal of the whole run: nothing was changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) reason: &'static str,
    pub(crate) detail: String,
}

fn refusal(reason: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal {
        reason,
        detail: detail.into(),
    }
}

/// What happened to one configured pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The readahead was written; `after` is the value read back.
    Set {
        disk: String,
        before: u32,
        after: u32,
    },
    /// Nothing written: not x86_64, or already [`READ_AHEAD_KB`].
    Unchanged { disk: String, value: u32 },
    /// The pool's disk is not one this verb may touch; nothing written.
    Refused { reason: &'static str },
    /// An I/O step failed.
    Failed { step: &'static str, errno: Errno },
}

/// One configured pool and its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PoolResult {
    pub(crate) pool: String,
    pub(crate) outcome: Outcome,
}

/// One mountinfo entry, as far as this verb cares.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    id: u64,
    dev: String,
    point: String,
}

/// Runs the verb on `host`.
pub(crate) fn run(host: &Host) -> Result<Vec<PoolResult>, Refusal> {
    let pools = pool_rows(host)?;
    let mounts = mountinfo(host)?;
    let mut os_disks: Vec<String> = Vec::new();
    for m in mounts
        .iter()
        .filter(|m| OS_MOUNTS.contains(&m.point.as_str()))
    {
        // SEAM-04 INV-PF-44: the OS disk is never enrolled; an OS mount that cannot be matched to a disk fails closed
        let disks = os_disks_of(host, &m.dev).map_err(|why| {
            refusal(
                "os-disk-unresolved",
                format!("{} ({}): {why}", m.point, m.dev),
            )
        })?;
        os_disks.extend(disks);
    }
    let mut done: Vec<String> = Vec::new();
    let mut out = Vec::with_capacity(pools.len());
    for pool in pools {
        let outcome = apply(host, &pool, &mounts, &os_disks, &mut done);
        out.push(PoolResult { pool, outcome });
    }
    Ok(out)
}

/// Whether `name` is an effective config generation's file name, `effective-<digits>.json` (so no `/`).
fn is_effective_name(name: &str) -> bool {
    name.strip_prefix("effective-")
        .and_then(|r| r.strip_suffix(".json"))
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// The config's `pools`, after proving the directory and the file are written only by root or `nvstx-agent`.
fn pool_rows(host: &Host) -> Result<Vec<String>, Refusal> {
    // XO ruling (a), 13 November 2026: the SEAM-19 §3.9 layout (`services/storage/` nvstx-agent:nvstx-storage 0750,
    // `current.json -> effective-<gen>.json` 0440) is trusted; the agent already drives the helper queue
    let trusted = |uid: u32| uid == host.root_uid || host.agent_uid == Some(uid);
    let dir = fsview::open_dir(&host.root, STORAGE_CONFIG_DIR).map_err(|e| match e {
        Errno::NOENT => refusal("config-missing", STORAGE_CONFIG_DIR),
        Errno::LOOP | Errno::NOTDIR | Errno::XDEV => refusal("config-symlink", STORAGE_CONFIG_DIR),
        e => refusal("config-unreadable", format!("{STORAGE_CONFIG_DIR}: {e}")),
    })?;
    let dm = fsview::meta(&dir).map_err(|e| refusal("config-unreadable", e.to_string()))?;
    if !trusted(dm.uid) {
        return Err(refusal("config-dir-owner", format!("uid {}", dm.uid)));
    }
    if dm.other_writable() {
        return Err(refusal(
            "config-dir-writable",
            format!("mode {:o}", dm.perm),
        ));
    }
    // exactly one link is followed: current.json to a sibling effective-<digits>.json; a plain file is read as is
    let name = match readlinkat(&dir, CURRENT, Vec::new()) {
        Ok(target) => {
            let target = target.to_str().unwrap_or_default();
            if !is_effective_name(target) {
                return Err(refusal("config-link-target", target.to_owned()));
            }
            target.to_owned()
        }
        Err(Errno::INVAL) => CURRENT.to_owned(),
        Err(Errno::NOENT) => return Err(refusal("config-missing", STORAGE_CONFIG)),
        Err(e) => {
            return Err(refusal(
                "config-unreadable",
                format!("{STORAGE_CONFIG}: {e}"),
            ));
        }
    };
    let fd = fsview::open_file(&dir, &name).map_err(|e| match e {
        Errno::NOENT => refusal("config-missing", name.clone()),
        Errno::LOOP | Errno::NOTDIR | Errno::XDEV => refusal("config-symlink", name.clone()),
        e => refusal("config-unreadable", format!("{name}: {e}")),
    })?;
    let meta = fsview::meta(&fd).map_err(|e| refusal("config-unreadable", e.to_string()))?;
    if meta.kind != Kind::Regular {
        return Err(refusal("config-not-a-file", name));
    }
    if !trusted(meta.uid) {
        return Err(refusal("config-owner", format!("uid {}", meta.uid)));
    }
    if meta.group_writable() || meta.other_writable() {
        return Err(refusal("config-writable", format!("mode {:o}", meta.perm)));
    }
    let limit = u64::try_from(MAX_FILE_BYTES).unwrap_or(u64::MAX);
    let bytes =
        fsview::read_bounded(fd, limit).map_err(|e| refusal("config-unreadable", e.to_string()))?;
    let cfg = EffectiveConfig::<PoolRows>::parse(&bytes, "storage")
        .map_err(|e| refusal("config-invalid", e.to_string()))?;
    let pools = cfg.values.pools;
    if pools.is_empty() || pools.len() > MAX_POOLS {
        return Err(refusal("config-invalid", "pools must list 1-16 pool roots"));
    }
    Ok(pools)
}

/// This process's mount table.
fn mountinfo(host: &Host) -> Result<Vec<Mount>, Refusal> {
    let rel = format!("proc/{}/mountinfo", host.pid);
    let bytes = fsview::open_file(&host.root, &rel)
        .and_then(|fd| fsview::read_bounded(fd, MAX_MOUNTINFO))
        .map_err(|e| refusal("mountinfo", format!("{rel}: {e}")))?;
    let text = String::from_utf8(bytes).map_err(|_| refusal("mountinfo", "not UTF-8"))?;
    text.lines()
        .map(|line| parse_mount(line).ok_or_else(|| refusal("mountinfo", line.to_owned())))
        .collect()
}

fn parse_mount(line: &str) -> Option<Mount> {
    let mut f = line.split(' ');
    let id = f.next()?.parse().ok()?;
    let _parent = f.next()?;
    let dev = f.next()?;
    let (maj, min) = dev.split_once(':')?;
    maj.parse::<u32>().ok()?;
    min.parse::<u32>().ok()?;
    let _root = f.next()?;
    let point = unescape(f.next()?)?;
    Some(Mount {
        id,
        dev: dev.to_owned(),
        point,
    })
}

/// mountinfo's octal escapes (`\040` space, `\011` tab, `\012` newline, `\134` backslash).
fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'\\' {
            let oct = std::str::from_utf8(b.get(i + 1..i + 4)?).ok()?;
            out.push(u8::from_str_radix(oct, 8).ok()?);
            i += 4;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `rel` resolved lexically against `base` (both relative, `/`-separated); `None` if it is absolute or climbs above
/// the root.
fn join_norm(base: &str, rel: &str) -> Option<String> {
    if rel.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = base.split('/').filter(|c| !c.is_empty()).collect();
    for c in rel.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            c => parts.push(c),
        }
    }
    Some(parts.join("/"))
}

/// The canonical sysfs node (relative to the root) of block device `dev` (`maj:min`), or why there is none.
fn node_of(host: &Host, dev: &str) -> Result<String, &'static str> {
    let link = format!("{SYS_DEV_BLOCK}/{dev}");
    let target =
        readlinkat(&host.root, link.as_str(), Vec::new()).map_err(|_| "not-a-block-device")?;
    let target = target.to_str().map_err(|_| "not-a-block-device")?;
    let node = join_norm(SYS_DEV_BLOCK, target).ok_or("not-a-block-device")?;
    if !node.starts_with("sys/devices/") {
        return Err("not-a-block-device");
    }
    Ok(node)
}

fn is_partition(host: &Host, node: &str) -> Result<bool, Errno> {
    match fsview::open_file(&host.root, &format!("{node}/partition")) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The canonical nodes of `node`'s `slaves/` (empty for a plain device).
fn slaves(host: &Host, node: &str) -> Result<Vec<String>, Errno> {
    let dir_rel = format!("{node}/slaves");
    let fd = match fsview::open_dir(&host.root, &dir_rel) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    let mut dir = Dir::read_from(&fd)?;
    while let Some(entry) = dir.read() {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        let target = readlinkat(&fd, entry.file_name(), Vec::new())?;
        let target = target.to_str().map_err(|_| Errno::INVAL)?;
        out.push(join_norm(&dir_rel, target).ok_or(Errno::INVAL)?);
    }
    Ok(out)
}

/// The parent disk of a partition node.
fn parent(node: &str) -> String {
    node.rsplit_once('/')
        .map_or_else(|| node.to_owned(), |(p, _)| p.to_owned())
}

/// The whole disks behind an OS mount's device: a partition's parent; a stacked device's slaves, one level, each
/// to its disk. Anything else unresolvable is an error (fail closed).
fn os_disks_of(host: &Host, dev: &str) -> Result<Vec<String>, String> {
    let node = node_of(host, dev).map_err(str::to_owned)?;
    let under = slaves(host, &node).map_err(|e| format!("slaves: {e}"))?;
    let nodes = if under.is_empty() { vec![node] } else { under };
    let mut out = Vec::with_capacity(nodes.len());
    for n in nodes {
        if !slaves(host, &n)
            .map_err(|e| format!("slaves: {e}"))?
            .is_empty()
        {
            return Err(format!("{n}: stacked more than one level"));
        }
        let whole = if is_partition(host, &n).map_err(|e| format!("partition: {e}"))? {
            parent(&n)
        } else {
            n
        };
        out.push(whole);
    }
    Ok(out)
}

/// A configured pool path in the one form storage accepts: absolute, normalised, not `/`.
fn pool_rel(pool: &str) -> Option<&str> {
    let rel = pool.strip_prefix('/')?;
    let ok = !rel.is_empty()
        && rel
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..");
    ok.then_some(rel)
}

fn apply(
    host: &Host,
    pool: &str,
    mounts: &[Mount],
    os_disks: &[String],
    done: &mut Vec<String>,
) -> Outcome {
    let refused = |reason| Outcome::Refused { reason };
    let Some(rel) = pool_rel(pool) else {
        return refused("path");
    };
    // INV-DEP-66-style resolution: beneath the root, no symlink in any component
    let fd = match fsview::open_dir(&host.root, rel) {
        Ok(fd) => fd,
        Err(Errno::LOOP | Errno::NOTDIR | Errno::XDEV) => return refused("symlink-or-escape"),
        Err(Errno::NOENT) => return refused("absent"),
        Err(errno) => {
            return Outcome::Failed {
                step: "open",
                errno,
            };
        }
    };
    let mnt_id = match statx(&fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID) {
        Ok(st) if st.stx_mask & StatxFlags::MNT_ID.bits() != 0 => st.stx_mnt_id,
        Ok(_) => return refused("not-a-mount-point"),
        Err(errno) => {
            return Outcome::Failed {
                step: "statx",
                errno,
            };
        }
    };
    // the opened directory is the root of exactly the mount configured at this path
    let Some(m) = mounts.iter().rfind(|m| m.id == mnt_id && m.point == pool) else {
        return refused("not-a-mount-point");
    };
    let node = match node_of(host, &m.dev) {
        Ok(n) => n,
        Err(why) => return refused(why),
    };
    match is_partition(host, &node) {
        Ok(true) => return refused("partition"),
        Ok(false) => {}
        Err(errno) => {
            return Outcome::Failed {
                step: "partition",
                errno,
            };
        }
    }
    match slaves(host, &node) {
        Ok(s) if !s.is_empty() => return refused("stacked"),
        Ok(_) => {}
        Err(errno) => {
            return Outcome::Failed {
                step: "slaves",
                errno,
            };
        }
    }
    // a native-multipath NVMe namespace is a real disk whose node sits under devices/virtual/nvme-subsystem (SEAM-04
    // 0.5); every other virtual device (loop, zram, dm, md, ...) is refused
    if node.starts_with("sys/devices/virtual/") && !node.starts_with(NVME_SUBSYSTEM) {
        return refused("virtual");
    }
    // SEAM-04 INV-PF-44: never the OS disk
    if os_disks.contains(&node) {
        return refused("os-disk");
    }
    if done.contains(&node) {
        return refused("duplicate-disk");
    }
    done.push(node.clone());
    let disk = node.rsplit('/').next().unwrap_or(&node).to_owned();
    let attr = format!("{node}/queue/read_ahead_kb");
    let before = match read_kb(host, &attr) {
        Ok(v) => v,
        Err(errno) => {
            return Outcome::Failed {
                step: "read-before",
                errno,
            };
        }
    };
    if !host.writes || before == READ_AHEAD_KB {
        return Outcome::Unchanged {
            disk,
            value: before,
        };
    }
    if let Err(errno) = write_kb(host, &attr, READ_AHEAD_KB) {
        return Outcome::Failed {
            step: "write",
            errno,
        };
    }
    match read_kb(host, &attr) {
        Ok(after) => Outcome::Set {
            disk,
            before,
            after,
        },
        Err(errno) => Outcome::Failed {
            step: "read-after",
            errno,
        },
    }
}

fn read_kb(host: &Host, rel: &str) -> Result<u32, Errno> {
    let fd = fsview::open_file(&host.root, rel)?;
    let bytes = fsview::read_bounded(fd, 32)?;
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .ok_or(Errno::INVAL)
}

fn write_kb(host: &Host, rel: &str, kb: u32) -> Result<(), Errno> {
    let fd = fsview::retry_eagain(|| {
        openat2(
            &host.root,
            rel,
            OFlags::WRONLY | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
    })?;
    std::fs::File::from(fd)
        .write_all(format!("{kb}\n").as_bytes())
        .map_err(|e| e.raw_os_error().map_or(Errno::IO, Errno::from_raw_os_error))
}

/// The exit status of a run: 70 if any step failed or a write did not take, else 78 if anything was refused, else 0.
pub(crate) fn exit_of(r: &Result<Vec<PoolResult>, Refusal>) -> u8 {
    let Ok(pools) = r else {
        return EX_CONFIG;
    };
    let failed = pools.iter().any(|p| match &p.outcome {
        Outcome::Failed { .. } => true,
        Outcome::Set { after, .. } => *after != READ_AHEAD_KB,
        _ => false,
    });
    if failed {
        EX_SOFTWARE
    } else if pools
        .iter()
        .any(|p| matches!(p.outcome, Outcome::Refused { .. }))
    {
        EX_CONFIG
    } else {
        0
    }
}

/// Logs every outcome: one stderr line and one `tracing` event each, then the summary line.
pub(crate) fn report(r: &Result<Vec<PoolResult>, Refusal>, arch_writes: bool) {
    const P: &str = "nv-stx-helper pool-readahead:";
    match r {
        Err(e) => {
            tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.reason = e.reason,
                f.detail = %e.detail, "pool readahead refused; nothing changed");
            stderr_line(&format!(
                "{P} refused reason={} detail={}; nothing changed",
                e.reason, e.detail
            ));
        }
        Ok(pools) => {
            for p in pools {
                match &p.outcome {
                    Outcome::Set {
                        disk,
                        before,
                        after,
                    } => {
                        tracing::info!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.pool = %p.pool,
                            f.disk = %disk, f.before = before, f.after = after, "pool readahead set");
                        stderr_line(&format!(
                            "{P} pool={} disk={disk} read_ahead_kb before={before} after={after}",
                            p.pool
                        ));
                    }
                    Outcome::Unchanged { disk, value } => {
                        let why = if arch_writes {
                            "already set"
                        } else {
                            "not x86_64 (data_read_advice instead)"
                        };
                        tracing::info!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.pool = %p.pool,
                            f.disk = %disk, f.value = value, f.why = why, "pool readahead unchanged");
                        stderr_line(&format!(
                            "{P} pool={} disk={disk} read_ahead_kb={value} unchanged ({why})",
                            p.pool
                        ));
                    }
                    Outcome::Refused { reason } => {
                        tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.pool = %p.pool,
                            f.reason = reason, "pool readahead refused");
                        stderr_line(&format!("{P} refused pool={} reason={reason}", p.pool));
                    }
                    Outcome::Failed { step, errno } => {
                        tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.pool = %p.pool,
                            f.step = step, f.errno = %errno, "pool readahead failed");
                        stderr_line(&format!(
                            "{P} failed pool={} step={step} errno={errno}",
                            p.pool
                        ));
                    }
                }
            }
        }
    }
    stderr_line(&format!("{P} result exit={}", exit_of(r)));
}

/// Runs the verb on the real host and returns the exit status (0, 70 or 78).
pub(crate) fn run_system() -> u8 {
    match Host::system() {
        Ok(host) => {
            let r = run(&host);
            report(&r, host.writes);
            exit_of(&r)
        }
        Err(e) => {
            stderr_line(&format!(
                "nv-stx-helper pool-readahead: failed step=open-root errno={e}"
            ));
            EX_SOFTWARE
        }
    }
}

#[cfg(test)]
#[path = "pool_readahead_tests.rs"]
mod tests;
