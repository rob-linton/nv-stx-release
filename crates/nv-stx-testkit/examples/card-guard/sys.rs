//! Card-side sources for `card-guard`: sysfs, procfs, statvfs and the command outputs it samples. Every path goes
//! through `Root` so host tests run against a fixture tree; commands come from `Env` so tests use fake scripts.

use nv_stx_testkit::guard::{Cooling, CpuFreq, NvmeThermal, Pressure};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Filesystem prefix: `/` on the card, a fixture directory in host tests.
#[derive(Debug, Clone)]
pub(crate) struct Root(pub(crate) PathBuf);

impl Root {
    pub(crate) fn at(&self, abs: &str) -> PathBuf {
        self.0.join(abs.trim_start_matches('/'))
    }
    fn read(&self, abs: &str) -> Option<String> {
        fs::read_to_string(self.at(abs))
            .ok()
            .map(|s| s.trim().to_owned())
    }
    fn entries(&self, abs: &str) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.at(abs))
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }
}

/// Temperatures in milli-degrees C, information only (D25): every hwmon `tempN_input` and thermal zone.
pub(crate) fn temps(r: &Root) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    for h in r.entries("/sys/class/hwmon") {
        let base = format!("/sys/class/hwmon/{h}");
        let name = r.read(&format!("{base}/name")).unwrap_or_default();
        for f in r.entries(&base) {
            if let Some(n) = f
                .strip_prefix("temp")
                .and_then(|s| s.strip_suffix("_input"))
            {
                let label = r
                    .read(&format!("{base}/temp{n}_label"))
                    .unwrap_or_else(|| format!("temp{n}"));
                if let Some(v) = r
                    .read(&format!("{base}/{f}"))
                    .and_then(|s| s.parse::<i64>().ok())
                {
                    out.insert(format!("{h}/{name}/{label}"), v);
                }
            }
        }
    }
    for z in r.entries("/sys/class/thermal") {
        if z.starts_with("thermal_zone")
            && let Some(v) = r
                .read(&format!("/sys/class/thermal/{z}/temp"))
                .and_then(|s| s.parse::<i64>().ok())
        {
            out.insert(z, v);
        }
    }
    out
}

/// Cooling devices; `None` when a present device is unreadable.
pub(crate) fn cooling(r: &Root) -> Option<Vec<Cooling>> {
    let mut v = Vec::new();
    for c in r.entries("/sys/class/thermal") {
        if let Some(rest) = c.strip_prefix("cooling_device") {
            if rest.is_empty() {
                continue;
            }
            let base = format!("/sys/class/thermal/{c}");
            v.push(Cooling {
                kind: r.read(&format!("{base}/type")).unwrap_or_default(),
                cur: r.read(&format!("{base}/cur_state"))?.parse().ok()?,
                max: r.read(&format!("{base}/max_state"))?.parse().ok()?,
                name: c,
            });
        }
    }
    Some(v)
}

/// Per-CPU busy and idle jiffies from `/proc/stat`.
pub(crate) fn cpu_times(r: &Root) -> BTreeMap<String, (u64, u64)> {
    let mut m = BTreeMap::new();
    for line in r.read("/proc/stat").unwrap_or_default().lines() {
        let mut it = line.split_whitespace();
        let Some(cpu) = it.next() else { continue };
        if !cpu.starts_with("cpu") || cpu == "cpu" {
            continue;
        }
        let n: Vec<u64> = it.filter_map(|x| x.parse().ok()).collect();
        if n.len() >= 5 {
            let idle = n[3] + n[4];
            let total: u64 = n.iter().sum();
            m.insert(cpu.to_owned(), (total - idle, idle));
        }
    }
    m
}

/// cpufreq where exposed, with the busy fraction since `prev`.
pub(crate) fn cpufreq(
    r: &Root,
    prev: &BTreeMap<String, (u64, u64)>,
    now: &BTreeMap<String, (u64, u64)>,
) -> Vec<CpuFreq> {
    let mut v = Vec::new();
    for (cpu, (b1, i1)) in now {
        let base = format!("/sys/devices/system/cpu/{cpu}/cpufreq");
        let (Some(cur), Some(max)) = (
            r.read(&format!("{base}/scaling_cur_freq"))
                .and_then(|s| s.parse().ok()),
            r.read(&format!("{base}/scaling_max_freq"))
                .and_then(|s| s.parse().ok()),
        ) else {
            continue;
        };
        let (b0, i0) = prev.get(cpu).copied().unwrap_or((*b1, *i1));
        let (db, di) = (b1.saturating_sub(b0) as f64, i1.saturating_sub(i0) as f64);
        let busy = if db + di > 0.0 { db / (db + di) } else { 0.0 };
        v.push(CpuFreq {
            cpu: cpu.clone(),
            cur_khz: cur,
            max_khz: max,
            busy,
        });
    }
    v
}

fn free_pct(path: &Path) -> Option<f64> {
    let s = rustix::fs::statvfs(path).ok()?;
    if s.f_blocks == 0 {
        return None;
    }
    Some(s.f_bavail as f64 * 100.0 / s.f_blocks as f64)
}

/// F32 memory and disk state; `None` when meminfo or PSI is unreadable.
pub(crate) fn pressure(r: &Root, data_mount: Option<&str>) -> Option<Pressure> {
    let mem = r.read("/proc/meminfo")?;
    let avail = mem
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    let psi = r.read("/proc/pressure/memory")?;
    let full = psi
        .lines()
        .find(|l| l.starts_with("full"))?
        .split_whitespace()
        .find_map(|f| f.strip_prefix("avg10="))?
        .parse()
        .ok()?;
    Some(Pressure {
        mem_available_kib: avail,
        psi_full_avg10: full,
        root_free_pct: free_pct(&r.at("/"))?,
        data_free_pct: data_mount.and_then(|m| free_pct(&r.at(m))),
    })
}

/// Boot NVMe present (`nvme0` in sysfs and its namespace block device).
pub(crate) fn nvme0_present(r: &Root) -> bool {
    r.at("/sys/class/nvme/nvme0").exists() && r.at("/dev/nvme0n1").exists()
}

/// A host-profile guard device present: its block device in sysfs (with its `device` link) and its `/dev` node. `ns`
/// comes from `guard::nvme_namespace`, so it holds no `/` or `..`.
pub(crate) fn guard_device_present(r: &Root, ns: &str) -> bool {
    r.at(&format!("/sys/block/{ns}/device")).exists() && r.at(&format!("/dev/{ns}")).exists()
}

/// The model string of the device behind namespace `ns` (`/sys/block/<ns>/device/model`, trimmed), or `None` if
/// unreadable. Read through the block device, never from a controller named after the namespace's index: under native
/// NVMe multipath the `X` of `nvmeXnY` is the subsystem instance, not a controller number, so `/sys/class/nvme/nvmeX`
/// can be another device.
pub(crate) fn nvme_model(r: &Root, ns: &str) -> Option<String> {
    r.read(&format!("/sys/block/{ns}/device/model"))
        .map(|m| m.trim().to_owned())
}

/// The NVMe-oF controller with subsystem `nqn` is present.
pub(crate) fn data_disk_present(r: &Root, nqn: &str) -> bool {
    r.entries("/sys/class/nvme").iter().any(|c| {
        r.read(&format!("/sys/class/nvme/{c}/subsysnqn")).as_deref() == Some(nqn)
            && r.read(&format!("/sys/class/nvme/{c}/state")).as_deref() != Some("dead")
    })
}

/// mlx5 `fw_fatal` error counts from `devlink -j health show` (shape qualified on the card in part D).
pub(crate) fn devlink_fw_fatal(json: &str) -> Option<BTreeMap<String, u64>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut out = BTreeMap::new();
    for (dev, reps) in v.get("health")?.as_object()? {
        for rep in reps.as_array()? {
            if rep.get("reporter").and_then(|x| x.as_str()) == Some("fw_fatal") {
                out.insert(
                    dev.clone(),
                    rep.get("error").and_then(serde_json::Value::as_u64)?,
                );
            }
        }
    }
    Some(out)
}

/// `systemctl show -p NRestarts,ActiveEnterTimestamp <units>` output: one block per unit, in order.
pub(crate) fn unit_states(out: &str, units: &[String]) -> Option<BTreeMap<String, String>> {
    let blocks: Vec<&str> = out
        .split("\n\n")
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .collect();
    if blocks.len() != units.len() {
        return None;
    }
    Some(
        units
            .iter()
            .cloned()
            .zip(blocks.iter().map(|b| b.replace('\n', ";")))
            .collect(),
    )
}

/// PIDs of live processes in process group `pgid` (from `/proc`, always the real one).
pub(crate) fn group_members(pgid: i32) -> Vec<u32> {
    let mut v = Vec::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // Fields after the `comm` in parentheses: state ppid pgrp ...
        let Some(rest) = stat.rsplit_once(')').map(|(_, r)| r) else {
            continue;
        };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() > 2 && f[2].parse::<i32>().ok() == Some(pgid) && f[0] != "Z" {
            v.push(pid);
        }
    }
    v
}

/// PIDs whose command line contains `needle` (the `no-stray-processes` probe).
pub(crate) fn procs_matching(needle: &str) -> Vec<u32> {
    let mut v = Vec::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == std::process::id() {
            continue;
        }
        if let Ok(c) = fs::read(format!("/proc/{pid}/cmdline")) {
            let s = String::from_utf8_lossy(&c).replace('\0', " ");
            if s.contains(needle) {
                v.push(pid);
            }
        }
    }
    v
}

/// Parses the smart-log stream: JSON documents separated by a `--` line.
pub(crate) fn take_smart_doc(buf: &mut String) -> Option<Option<NvmeThermal>> {
    let i = buf.find("\n--\n")?;
    let doc: String = buf.drain(..i + 4).collect();
    Some(nv_stx_testkit::guard::parse_smart_log(&doc[..i]))
}
