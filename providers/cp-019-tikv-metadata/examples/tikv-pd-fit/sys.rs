//! Read-only host facts: mount identity, free space, open-file limit and per-process CPU/RSS
//! (`tests/benchmarks/m0/tikv-pd-METHOD.md` §3.1, §3.4, §3.6).

use std::path::Path;

/// The mount that contains `path` (longest mount-point prefix), from `/proc/self/mountinfo` text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    pub(crate) mount_point: String,
    pub(crate) fstype: String,
    pub(crate) source: String,
}

pub(crate) fn mount_of(mountinfo: &str, path: &str) -> Option<Mount> {
    let mut best: Option<Mount> = None;
    for line in mountinfo.lines() {
        // a malformed line is skipped, never allowed to end the search early
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(mp) = left.split(' ').nth(4).map(unescape) else {
            continue;
        };
        let mut r = right.split(' ');
        let (Some(fstype), Some(source)) = (r.next(), r.next()) else {
            continue;
        };
        let (fstype, source) = (fstype.to_string(), source.to_string());
        let inside = path == mp || mp == "/" || path.starts_with(&format!("{mp}/"));
        if inside
            && best
                .as_ref()
                .is_none_or(|b| mp.len() >= b.mount_point.len())
        {
            best = Some(Mount {
                mount_point: mp,
                fstype,
                source,
            });
        }
    }
    best
}

fn unescape(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\134", "\\")
}

/// Fails closed unless `path` sits on an XFS mount whose source is `expected_source` (method §3.1 item 4).
pub(crate) fn check_mount(
    mountinfo: &str,
    path: &str,
    expected_source: &str,
) -> Result<Mount, String> {
    let m = mount_of(mountinfo, path).ok_or_else(|| format!("{path}: no mount found"))?;
    if m.fstype != "xfs" {
        return Err(format!(
            "{path} is on {} ({}), not xfs",
            m.mount_point, m.fstype
        ));
    }
    if m.source != expected_source {
        return Err(format!(
            "{path} is on {} from {}, expected {expected_source}",
            m.mount_point, m.source
        ));
    }
    Ok(m)
}

/// Free-space floor verdict (method §3.6 [PROPOSED]: alarm below 10 %, refuse below 5 % of the filesystem).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Floor {
    Ok,
    Alarm,
    Refuse,
}

pub(crate) fn floor(total: u64, available: u64) -> Floor {
    // integer arithmetic on bytes: available/total < 5 % ⇔ available*100 < total*5
    let (a, t) = (u128::from(available) * 100, u128::from(total));
    if a < t * 5 {
        Floor::Refuse
    } else if a < t * 10 {
        Floor::Alarm
    } else {
        Floor::Ok
    }
}

/// `(total_bytes, available_bytes)` of the filesystem holding `path`.
pub(crate) fn space(path: &Path) -> Result<(u64, u64), String> {
    let v = rustix::fs::statvfs(path).map_err(|e| format!("statvfs {}: {e}", path.display()))?;
    let total = v
        .f_blocks
        .checked_mul(v.f_frsize)
        .ok_or("statvfs overflow")?;
    let avail = v
        .f_bavail
        .checked_mul(v.f_frsize)
        .ok_or("statvfs overflow")?;
    Ok((total, avail))
}

/// Soft "Max open files" from `/proc/<pid>/limits` text.
pub(crate) fn open_files_soft(limits: &str) -> Option<u64> {
    let l = limits.lines().find(|l| l.starts_with("Max open files"))?;
    l.split_whitespace().nth(3)?.parse().ok()
}

/// `(utime + stime)` clock ticks from `/proc/<pid>/stat` text (fields 14 and 15, counted after the `)`).
pub(crate) fn cpu_ticks(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // after ")" the first field is state (field 3), so utime (14) is index 11 and stime (15) index 12
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

/// `VmRSS` in KiB from `/proc/<pid>/status` text.
pub(crate) fn rss_kib(status: &str) -> Option<u64> {
    status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MI: &str = "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n\
                      90 22 259:5 / /mnt/kingston1tb rw,noatime shared:40 - xfs /dev/nvme1n1 rw,attr2\n\
                      91 22 0:5 / /mnt/king rw - tmpfs tmpfs rw\n";

    #[test]
    fn mount_identity_is_checked_both_ways() {
        let m = check_mount(MI, "/mnt/kingston1tb/nv-stx-meta/tikv", "/dev/nvme1n1");
        assert_eq!(m.map(|m| m.mount_point), Ok("/mnt/kingston1tb".to_string()));
        // a prefix that is not a path component does not match, so this lands on the root ext4: refused
        assert!(check_mount(MI, "/mnt/kingston1tbX/d", "/dev/nvme1n1").is_err());
        // right filesystem, wrong device: refused
        assert!(check_mount(MI, "/mnt/kingston1tb/d", "/dev/nvme2n1").is_err());
        assert!(check_mount(MI, "/home/x", "/dev/nvme0n1p2").is_err());
    }

    #[test]
    fn floor_thresholds() {
        assert_eq!(floor(1000, 100), Floor::Ok);
        assert_eq!(floor(1000, 99), Floor::Alarm);
        assert_eq!(floor(1000, 50), Floor::Alarm);
        assert_eq!(floor(1000, 49), Floor::Refuse);
        assert_eq!(floor(u64::MAX, u64::MAX), Floor::Ok);
    }

    #[test]
    fn proc_parsers() {
        let stat = "1234 (tikv server) S 1 2 3 4 5 6 7 8 9 10 250 50 0 0 20 0 30 0 100 2000 300";
        assert_eq!(cpu_ticks(stat), Some(300));
        assert_eq!(cpu_ticks("garbage"), None);
        assert_eq!(rss_kib("Name:\tx\nVmRSS:\t  2527612 kB\n"), Some(2_527_612));
        assert_eq!(rss_kib("Name:\tx\n"), None);
        let limits = "Limit Soft Limit Hard Limit Units\nMax open files            1024                 1048576              files\n";
        assert_eq!(open_files_soft(limits), Some(1024));
    }
}
