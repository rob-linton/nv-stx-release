//! Block-device facts from sysfs (SEAM-04 §3.2 steps 1-3, 0.5): the read-only gatherer behind `discover`.
//!
//! The reader starts at a sysfs root (`/sys` on a card, a directory tree in tests). It only opens, lists and resolves
//! entries, and never writes. Every attribute read is bounded. The layout it relies on was read on fsp01 in card window
//! 5 (`evidence/runs/wp-m0-03-window-5-20261101/w51-sysfs-nvme.txt`):
//! - a plain NVMe namespace sits under its controller (`…/nvme/nvme0/nvme0n1`);
//! - the NVMe-oF data disk is a multipath head under its subsystem (`/sys/devices/virtual/nvme-subsystem/nvme-subsys1/
//!   nvme1n1`).
//!
//! The `subsysnqn` and `nguid` attribute formats are still to be read on the card. Anything unreadable or unexpected
//! fails closed: the disk is classified `unknown`, or given kind "none", or discovery fails with `PF_IO`. It is never
//! guessed DPU-owned.

use std::io::Read;
use std::path::{Path, PathBuf};

use nv_stx_encoded_store::pool::{DeviceIdKind, DeviceIdentity, MediaClass};
use nv_stx_errors::NvStxError;

use super::{BlockDeviceFacts, DevNo, DiscoveryError, io_err};

/// Upper bound on one sysfs attribute, in bytes (sysfs attributes are at most a page).
pub const MAX_ATTR: usize = 4096;
/// Upper bound on entries in one sysfs class directory (`class/block`, `class/nvme`).
pub const MAX_ENTRIES: usize = 4096;

const NGUID_LEN: usize = 16;

/// Reads an attribute. A missing file is `Ok(None)`; anything else unreadable, oversized or not UTF-8 is an error.
fn attr(p: &Path) -> Result<Option<String>, NvStxError> {
    let f = match std::fs::File::open(p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(io_err(DiscoveryError::SysfsUnreadable)),
    };
    let mut buf = Vec::new();
    f.take(u64::try_from(MAX_ATTR.saturating_add(1)).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .map_err(|_| io_err(DiscoveryError::SysfsUnreadable))?;
    if buf.len() > MAX_ATTR {
        return Err(io_err(DiscoveryError::SysfsAttributeTooLarge));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| io_err(DiscoveryError::SysfsMalformed))
}

/// An attribute with surrounding whitespace removed (sysfs pads serials with spaces and ends values with `\n`).
fn attr_trim(p: &Path) -> Result<Option<String>, NvStxError> {
    Ok(attr(p)?.map(|s| s.trim().to_owned()))
}

/// The entry names of a class directory, sorted, bounded. A missing directory is empty.
fn class_entries(dir: &Path) -> Result<Vec<String>, NvStxError> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(io_err(DiscoveryError::SysfsUnreadable)),
    };
    let mut out = Vec::new();
    for e in rd {
        let e = e.map_err(|_| io_err(DiscoveryError::SysfsUnreadable))?;
        if out.len() >= MAX_ENTRIES {
            return Err(io_err(DiscoveryError::SysfsTooManyEntries));
        }
        out.push(e.file_name().to_string_lossy().into_owned());
    }
    out.sort();
    Ok(out)
}

fn resolve(p: &Path) -> Result<PathBuf, NvStxError> {
    std::fs::canonicalize(p).map_err(|_| io_err(DiscoveryError::SysfsUnreadable))
}

/// The `maj:min` device number, or `None` when the entry has no `dev` attribute (a hidden per-path namespace, for
/// example; it is skipped, so a mount on it stays unresolved). A present but malformed value is an error.
fn dev_no(dir: &Path) -> Result<Option<DevNo>, NvStxError> {
    let Some(s) = attr_trim(&dir.join("dev"))? else {
        return Ok(None);
    };
    let (ma, mi) = s
        .split_once(':')
        .ok_or(io_err(DiscoveryError::SysfsMalformed))?;
    Ok(Some((
        ma.parse()
            .map_err(|_| io_err(DiscoveryError::SysfsMalformed))?,
        mi.parse()
            .map_err(|_| io_err(DiscoveryError::SysfsMalformed))?,
    )))
}

/// A device with block devices under it in `slaves/` (device-mapper, md) is stacked, not a disk (§3.2, 0.5).
fn is_stacked(dir: &Path) -> Result<bool, NvStxError> {
    Ok(!class_entries(&dir.join("slaves"))?.is_empty())
}

fn media_class(name: &str, dir: &Path) -> Result<Option<MediaClass>, NvStxError> {
    if name.starts_with("nvme") {
        return Ok(Some(MediaClass::Nvme));
    }
    if name.starts_with("mmcblk") {
        return Ok(Some(MediaClass::Emmc));
    }
    Ok(
        match attr_trim(&dir.join("queue").join("rotational"))?.as_deref() {
            Some("1") => Some(MediaClass::Hdd),
            Some("0") => Some(MediaClass::Ssd),
            _ => None,
        },
    )
}

fn strip_nl(t: &str) -> &str {
    t.strip_suffix('\n').unwrap_or(t)
}

/// The `transport` attribute of the disk's NVMe controller, raw as read (§3.2 step 3, 0.5). For a multipath head it
/// is drawn from every controller whose `subsysnqn` equals the subsystem's; any non-`pcie` value wins, so one
/// host-exported path makes the device non-DPU-owned. `None` means unknown.
fn transport(sys: &Path, disk_dir: &Path) -> Result<Option<String>, NvStxError> {
    let Some(parent) = disk_dir.parent() else {
        return Ok(None);
    };
    // plain namespace: the parent is the controller
    if let Some(t) = attr(&parent.join("transport"))? {
        return Ok(Some(t));
    }
    // multipath head: the parent is an nvme-subsystem device
    let under_subsystem = parent
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|n| n == "nvme-subsystem");
    if !under_subsystem {
        return Ok(None);
    }
    let Some(nqn) = attr_trim(&parent.join("subsysnqn"))? else {
        return Ok(None);
    };
    let class_nvme = sys.join("class").join("nvme");
    let mut values = Vec::new();
    for c in class_entries(&class_nvme)? {
        let ctrl = resolve(&class_nvme.join(&c))?;
        if attr_trim(&ctrl.join("subsysnqn"))?.as_deref() != Some(nqn.as_str()) {
            continue;
        }
        if let Some(t) = attr(&ctrl.join("transport"))? {
            values.push(t);
        }
    }
    // SEAM-04 INV-PF-42: any path through a host-side service makes the whole device host-exported
    let non_pcie = values.iter().find(|t| strip_nl(t) != "pcie").cloned();
    Ok(non_pcie.or_else(|| values.into_iter().next()))
}

/// The NGUID as 16 bytes, if the attribute holds exactly 32 hex digits (with `-`, `:` or spaces ignored) that are not
/// all zero; otherwise `None` (§3.2 step 2, 0.5).
fn parse_nguid(s: &str) -> Option<Vec<u8>> {
    let hex: Vec<u8> = s
        .trim()
        .bytes()
        .filter(|b| !matches!(b, b'-' | b':' | b' '))
        .collect();
    // from_str_radix alone would accept a '+' sign; only hex digits make an NGUID
    if hex.len() != NGUID_LEN.checked_mul(2)? || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = Vec::with_capacity(NGUID_LEN);
    for pair in hex.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    (out.iter().any(|b| *b != 0)).then_some(out)
}

fn identity(disk_dir: &Path) -> Result<DeviceIdentity, NvStxError> {
    let serial = match disk_dir.parent() {
        Some(p) => attr_trim(&p.join("serial"))?.unwrap_or_default(),
        None => String::new(),
    };
    Ok(
        match attr(&disk_dir.join("nguid"))?
            .as_deref()
            .and_then(parse_nguid)
        {
            Some(id) => DeviceIdentity {
                kind: DeviceIdKind::Nguid,
                id,
                serial,
            },
            None => DeviceIdentity {
                kind: DeviceIdKind::None,
                id: Vec::new(),
                serial,
            },
        },
    )
}

/// Every whole disk under `sys/class/block`, with its partitions' device numbers, NVMe transport, identity and media
/// class (SEAM-04 §3.2 steps 1-3, 0.5). Software devices (`devices/virtual/block/`), stacked devices and disks with
/// no recognisable media class are left out. A candidate mount on a software device is skipped
/// (`read_software_devices`); one on any other unlisted device stays unresolved and discovery fails closed.
pub fn read_disks(sys: &Path) -> Result<Vec<BlockDeviceFacts>, NvStxError> {
    let sys = resolve(sys)?;
    let class_block = sys.join("class").join("block");
    let software = sys.join("devices").join("virtual").join("block");
    let mut disks: Vec<(String, PathBuf)> = Vec::new();
    let mut parts: Vec<(PathBuf, PathBuf)> = Vec::new(); // (parent disk dir, partition dir)
    for name in class_block_entries(&class_block)? {
        let dir = resolve(&class_block.join(&name))?;
        if dir.starts_with(&software) {
            continue;
        }
        if dir.join("partition").exists() {
            if let Some(parent) = dir.parent() {
                parts.push((parent.to_path_buf(), dir));
            }
            continue;
        }
        // SEAM-04 INV-PF-44: a stacked device is never taken for the disk under it; a mount on it stays unresolved
        if is_stacked(&dir)? {
            continue;
        }
        disks.push((name, dir));
    }
    let mut out = Vec::new();
    for (name, dir) in disks {
        let Some(media_class) = media_class(&name, &dir)? else {
            continue;
        };
        let Some(dev) = dev_no(&dir)? else {
            continue;
        };
        let mut partitions = Vec::new();
        for (parent, p) in &parts {
            if *parent == dir
                && let Some(d) = dev_no(p)?
            {
                partitions.push(d);
            }
        }
        let nvme_model = match (name.starts_with("nvme"), dir.parent()) {
            (true, Some(p)) => attr_trim(&p.join("model"))?,
            _ => None,
        };
        out.push(BlockDeviceFacts {
            dev,
            partitions,
            nvme_transport: transport(&sys, &dir)?,
            nvme_model,
            identity: identity(&dir)?,
            media_class,
            name,
        });
    }
    Ok(out)
}

/// The device numbers of the software block devices (loop, ram, zram) and their partitions: entries of
/// `sys/class/block` under `devices/virtual/block/` that are not stacked. Per SEAM-04 §3.2 they are not candidates,
/// so `discover` skips a mount on one instead of failing the pass. A stacked device there (device-mapper, md, with a
/// non-empty `slaves/`) is left out, so an XFS mount on it still fails discovery closed.
pub fn read_software_devices(sys: &Path) -> Result<Vec<DevNo>, NvStxError> {
    let sys = resolve(sys)?;
    let class_block = sys.join("class").join("block");
    let software = sys.join("devices").join("virtual").join("block");
    let mut out = Vec::new();
    for name in class_block_entries(&class_block)? {
        let dir = resolve(&class_block.join(&name))?;
        if !dir.starts_with(&software) {
            continue;
        }
        let whole = if dir.join("partition").exists() {
            dir.parent().map_or_else(|| dir.clone(), Path::to_path_buf)
        } else {
            dir.clone()
        };
        if is_stacked(&whole)? {
            continue;
        }
        if let Some(d) = dev_no(&dir)? {
            out.push(d);
        }
    }
    Ok(out)
}

fn class_block_entries(dir: &Path) -> Result<Vec<String>, NvStxError> {
    if !dir.is_dir() {
        // a sysfs root without class/block cannot describe the OS disk: fail closed
        return Err(io_err(DiscoveryError::SysfsUnreadable));
    }
    class_entries(dir)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn nguid_parsing_is_strict() {
        let want: Vec<u8> = (1u8..=16).collect();
        assert_eq!(
            parse_nguid("01020304-0506-0708-090a-0b0c0d0e0f10\n"),
            Some(want.clone())
        );
        assert_eq!(
            parse_nguid("01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10"),
            Some(want)
        );
        assert_eq!(parse_nguid("00000000-0000-0000-0000-000000000000"), None);
        assert_eq!(parse_nguid("0102"), None);
        assert_eq!(parse_nguid("zz020304-0506-0708-090a-0b0c0d0e0f10"), None);
        // a '+' sign parses under from_str_radix but is not a hex digit
        assert_eq!(parse_nguid("+1020304-0506-0708-090a-0b0c0d0e0f10"), None);
        assert_eq!(parse_nguid("01020304-0506-0708-090a-0b0c0d0e0f1011"), None);
        assert_eq!(parse_nguid(""), None);
    }
}
