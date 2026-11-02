//! D36 per-stage throughput telemetry: the server-side counters of the raw-S3 bed (lane nv-stx2's bed plan §3).
//!
//! - Parsers of `/proc/diskstats`, `/proc/net/dev` and `/proc/<pid>/{stat,status}`.
//! - [`snapshot`] (`host-facts counters`): one read of the named devices, interfaces and roles, timestamped with
//!   `CLOCK_BOOTTIME` from `/proc/uptime`, so two separate invocations share one clock.
//! - [`delta`] (`host-facts delta`): before/after differences, rates, and the logical-vs-physical reconciliation.
//!
//! A value that cannot be read is `"unavailable"`, never 0 (SEAM-18 INV-TEL-15). A counter that went backwards is
//! `"reset"`, never a negative or wrapped rate (SEAM-18 INV-TEL-16). CPU stays in ticks unless the caller gives the
//! bed's recorded `CLK_TCK`.

use serde_json::{Map, Value, json};

use crate::sys::Root;

/// Schema ID of a counters snapshot.
pub(crate) const SNAPSHOT: &str = "nv-stx.host-facts.counters.v1";
/// The kernel truncates `comm` to 15 bytes, so a longer role name could never match.
const COMM_MAX: usize = 15;

/// One process of a role: pid, CPU ticks, and (`VmRSS`, `VmHWM`) in KiB.
type ProcRow = (u32, ProcCpu, (Option<u64>, Option<u64>));

/// `/proc/diskstats` sectors are always 512 bytes, whatever the device's block size (kernel ABI).
pub(crate) const SECTOR_BYTES: u64 = 512;

/// One block device's cumulative counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Disk {
    pub(crate) reads: u64,
    pub(crate) read_bytes: u64,
    pub(crate) writes: u64,
    pub(crate) write_bytes: u64,
    pub(crate) io_ms: u64,
}

/// One network interface's cumulative counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Nic {
    pub(crate) rx_bytes: u64,
    pub(crate) rx_packets: u64,
    pub(crate) rx_errs: u64,
    pub(crate) rx_drop: u64,
    pub(crate) tx_bytes: u64,
    pub(crate) tx_packets: u64,
    pub(crate) tx_errs: u64,
    pub(crate) tx_drop: u64,
}

/// One process's CPU ticks (`USER_HZ`, never converted here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcCpu {
    pub(crate) comm: String,
    pub(crate) utime: u64,
    pub(crate) stime: u64,
    pub(crate) threads: u64,
}

/// The `/proc/diskstats` line of `device`, or `None` if it is absent or malformed. Fields (1-based): 3 name,
/// 4 reads completed, 6 sectors read, 8 writes completed, 10 sectors written, 13 ms doing I/O; kernels add
/// discard and flush fields after 14, which are ignored.
pub(crate) fn disk(diskstats: &str, device: &str) -> Option<Disk> {
    for line in diskstats.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.get(2) != Some(&device) {
            continue;
        }
        let n = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok());
        return Some(Disk {
            reads: n(3)?,
            read_bytes: n(5)?.checked_mul(SECTOR_BYTES)?,
            writes: n(7)?,
            write_bytes: n(9)?.checked_mul(SECTOR_BYTES)?,
            io_ms: n(12)?,
        });
    }
    None
}

/// The `/proc/net/dev` counters of `iface`, or `None` if it is absent or malformed. After `name:` come 8 receive
/// fields (bytes packets errs drop fifo frame compressed multicast) and 8 transmit fields.
pub(crate) fn nic(net_dev: &str, iface: &str) -> Option<Nic> {
    for line in net_dev.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != iface {
            continue;
        }
        let f: Vec<u64> = rest
            .split_whitespace()
            .map(|v| v.parse().ok())
            .collect::<Option<_>>()?;
        if f.len() < 16 {
            return None;
        }
        let g = |i: usize| f.get(i).copied();
        return Some(Nic {
            rx_bytes: g(0)?,
            rx_packets: g(1)?,
            rx_errs: g(2)?,
            rx_drop: g(3)?,
            tx_bytes: g(8)?,
            tx_packets: g(9)?,
            tx_errs: g(10)?,
            tx_drop: g(11)?,
        });
    }
    None
}

/// `/proc/<pid>/stat`: `comm` is the text between the first `(` and the **last** `)` (it may contain spaces and
/// parentheses); after it, field 14 `utime`, 15 `stime` and 20 `num_threads` (1-based over the whole line).
pub(crate) fn proc_cpu(stat: &str) -> Option<ProcCpu> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat.get(open.checked_add(1)?..close)?.to_owned();
    // fields after ") " start at field 3 (state)
    let rest: Vec<&str> = stat
        .get(close.checked_add(1)?..)?
        .split_whitespace()
        .collect();
    let n = |field: usize| {
        rest.get(field.checked_sub(3)?)
            .and_then(|v| v.parse::<u64>().ok())
    };
    Some(ProcCpu {
        comm,
        utime: n(14)?,
        stime: n(15)?,
        threads: n(20)?,
    })
}

/// `VmRSS` and `VmHWM` of `/proc/<pid>/status`, in KiB.
pub(crate) fn proc_mem(status: &str) -> (Option<u64>, Option<u64>) {
    let kib = |key: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.trim().strip_suffix("kB"))
            .and_then(|v| v.trim().parse().ok())
    };
    (kib("VmRSS:"), kib("VmHWM:"))
}

/// The value of an unreadable counter: never 0 (SEAM-18 INV-TEL-15).
fn unavailable(why: &str) -> Value {
    json!({ "unavailable": why })
}

/// Checks the names given on the command line: plain names only, and role names short enough for `comm`.
pub(crate) fn check_names(
    devices: &[String],
    ifaces: &[String],
    roles: &[String],
) -> Result<(), String> {
    for n in devices.iter().chain(ifaces).chain(roles) {
        if n.is_empty() || n.contains('/') || n.chars().any(char::is_whitespace) {
            return Err(format!("not a plain name: {n:?}"));
        }
    }
    if let Some(r) = roles.iter().find(|r| r.len() > COMM_MAX) {
        return Err(format!(
            "role {r:?} is longer than {COMM_MAX} bytes, so no comm can match it"
        ));
    }
    Ok(())
}

/// One snapshot of the named devices, interfaces and roles (read-only; nothing is started or written here).
pub(crate) fn snapshot(r: &Root, devices: &[String], ifaces: &[String], roles: &[String]) -> Value {
    let uptime = r.read("/proc/uptime").and_then(|s| {
        s.split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok())
    });
    let diskstats = r.read_raw("/proc/diskstats");
    let mut devs = Map::new();
    for d in devices {
        let v = match diskstats.as_deref().map(|s| disk(s, d)) {
            None => unavailable("/proc/diskstats unreadable"),
            Some(None) => unavailable("device absent or its line malformed"),
            Some(Some(x)) => {
                json!({"reads": x.reads, "read_bytes": x.read_bytes, "writes": x.writes,
                                    "write_bytes": x.write_bytes, "io_ms": x.io_ms})
            }
        };
        devs.insert(d.clone(), v);
    }
    let net_dev = r.read_raw("/proc/net/dev");
    let mut nics = Map::new();
    for i in ifaces {
        let v = match net_dev.as_deref().map(|s| nic(s, i)) {
            None => unavailable("/proc/net/dev unreadable"),
            Some(None) => unavailable("interface absent or its line malformed"),
            Some(Some(x)) => {
                json!({"rx_bytes": x.rx_bytes, "rx_packets": x.rx_packets, "rx_errs": x.rx_errs,
                                    "rx_drop": x.rx_drop, "tx_bytes": x.tx_bytes, "tx_packets": x.tx_packets,
                                    "tx_errs": x.tx_errs, "tx_drop": x.tx_drop})
            }
        };
        nics.insert(i.clone(), v);
    }
    let mut procs: Vec<ProcRow> = Vec::new();
    if !roles.is_empty()
        && let Ok(rd) = std::fs::read_dir(r.at("/proc"))
    {
        for e in rd.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            // a process may exit between the directory read and the file read: it is simply not counted
            let Some(cpu) = r
                .read_raw(&format!("/proc/{pid}/stat"))
                .and_then(|s| proc_cpu(&s))
            else {
                continue;
            };
            if roles.contains(&cpu.comm) {
                let mem = r
                    .read_raw(&format!("/proc/{pid}/status"))
                    .map_or((None, None), |s| proc_mem(&s));
                procs.push((pid, cpu, mem));
            }
        }
    }
    let mut rs = Map::new();
    for role in roles {
        let mine: Vec<&ProcRow> = procs.iter().filter(|(_, c, _)| c.comm == *role).collect();
        if mine.is_empty() {
            rs.insert(role.clone(), json!({ "absent": true }));
            continue;
        }
        let mut pids: Vec<u32> = mine.iter().map(|(p, _, _)| *p).collect();
        pids.sort_unstable();
        let sum = |f: &dyn Fn(&ProcCpu) -> u64| {
            mine.iter()
                .fold(0u64, |a, (_, c, _)| a.saturating_add(f(c)))
        };
        let rss: Option<u64> = mine.iter().map(|(_, _, m)| m.0).sum();
        let hwm: Option<u64> = mine
            .iter()
            .map(|(_, _, m)| m.1)
            .try_fold(0u64, |a, h| h.map(|h| a.max(h)));
        rs.insert(
            role.clone(),
            json!({"pids": pids, "utime_ticks": sum(&|c| c.utime), "stime_ticks": sum(&|c| c.stime),
                   "threads": sum(&|c| c.threads),
                   "rss_kib": rss.map_or_else(|| unavailable("VmRSS missing"), |v| json!(v)),
                   "hwm_kib": hwm.map_or_else(|| unavailable("VmHWM missing"), |v| json!(v))}),
        );
    }
    json!({
        "schema": SNAPSHOT,
        "boottime_s": uptime.map_or_else(|| unavailable("/proc/uptime unreadable"), |v| json!(v)),
        "devices": devs, "ifaces": nics, "roles": rs,
    })
}

/// The direction the reconciliation compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Write,
    Read,
}

/// The difference of one cumulative counter: `reset` if it went backwards, `unavailable` if either side is missing.
fn diff(before: &Value, after: &Value, key: &str) -> Value {
    match (
        before.get(key).and_then(Value::as_u64),
        after.get(key).and_then(Value::as_u64),
    ) {
        (Some(b), Some(a)) if a >= b => json!(a.saturating_sub(b)),
        (Some(_), Some(_)) => json!("reset"),
        _ => unavailable("counter missing in a snapshot"),
    }
}

fn diff_map(before: &Value, after: &Value, keys: &[&str], secs: Option<f64>) -> Value {
    if before.get("unavailable").is_some() || after.get("unavailable").is_some() {
        return unavailable("unavailable in a snapshot");
    }
    let mut out = Map::new();
    for k in keys {
        let d = diff(before, after, k);
        if let (Some(n), Some(s)) = (d.as_u64(), secs) {
            #[allow(clippy::cast_precision_loss)] // a rate for a report, not an exact count
            out.insert(format!("{k}_per_s"), json!(n as f64 / s));
        }
        out.insert((*k).to_owned(), d);
    }
    Value::Object(out)
}

/// The before/after deltas, rates over the `CLOCK_BOOTTIME` interval, and, given the logical bytes the driver
/// moved, the physical-over-logical ratio with its verdict against `[1, 1 + epsilon]`.
pub(crate) fn delta(
    before: &Value,
    after: &Value,
    clk_tck: Option<u64>,
    logical: Option<(u64, Direction)>,
    epsilon: f64,
) -> Result<Value, String> {
    for (n, v) in [("before", before), ("after", after)] {
        if v.get("schema").and_then(Value::as_str) != Some(SNAPSHOT) {
            return Err(format!("{n} is not a {SNAPSHOT} snapshot"));
        }
    }
    let t = |v: &Value| v.get("boottime_s").and_then(Value::as_f64);
    let secs = match (t(before), t(after)) {
        (Some(b), Some(a)) if a > b => Some(a - b),
        _ => None,
    };
    let section = |name: &str, keys: &[&str]| {
        let mut out = Map::new();
        let empty = Map::new();
        let b = before
            .get(name)
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        let a = after.get(name).and_then(Value::as_object).unwrap_or(&empty);
        for (k, bv) in b {
            let v = a.get(k).map_or_else(
                || unavailable("absent from the after snapshot"),
                |av| diff_map(bv, av, keys, secs),
            );
            out.insert(k.clone(), v);
        }
        Value::Object(out)
    };
    let devices = section(
        "devices",
        &["reads", "read_bytes", "writes", "write_bytes", "io_ms"],
    );
    let ifaces = section(
        "ifaces",
        &[
            "rx_bytes",
            "rx_packets",
            "rx_errs",
            "rx_drop",
            "tx_bytes",
            "tx_packets",
            "tx_errs",
            "tx_drop",
        ],
    );
    let mut roles = Map::new();
    let empty = Map::new();
    let (rb, ra) = (
        before
            .get("roles")
            .and_then(Value::as_object)
            .unwrap_or(&empty),
        after
            .get("roles")
            .and_then(Value::as_object)
            .unwrap_or(&empty),
    );
    for (k, b) in rb {
        let a = ra.get(k).unwrap_or(&Value::Null);
        let v = if b.get("absent").is_some() || a.get("absent").is_some() || a.is_null() {
            json!({ "absent": true })
        } else if b.get("pids") != a.get("pids") {
            // a different process set: its CPU is not comparable
            json!({ "restarted": true, "rss_kib": a.get("rss_kib") })
        } else {
            let ticks = |key: &str| diff(b, a, key).as_u64();
            let mut m = Map::new();
            match (ticks("utime_ticks"), ticks("stime_ticks")) {
                (Some(u), Some(s)) => {
                    m.insert("cpu_ticks".into(), json!(u.saturating_add(s)));
                    if let (Some(hz), Some(sec)) = (clk_tck.filter(|h| *h > 0), secs) {
                        #[allow(clippy::cast_precision_loss)]
                        let cpu_s = u.saturating_add(s) as f64 / hz as f64;
                        m.insert("cpu_s".into(), json!(cpu_s));
                        m.insert("cpu_cores".into(), json!(cpu_s / sec));
                    }
                }
                _ => {
                    m.insert("cpu_ticks".into(), json!("reset"));
                }
            }
            m.insert(
                "rss_kib".into(),
                a.get("rss_kib").cloned().unwrap_or(Value::Null),
            );
            m.insert(
                "hwm_kib".into(),
                a.get("hwm_kib").cloned().unwrap_or(Value::Null),
            );
            Value::Object(m)
        };
        roles.insert(k.clone(), v);
    }
    let mut out = json!({
        "interval_s": secs.map_or_else(|| unavailable("boottime missing or not increasing"), |s| json!(s)),
        "clk_tck": clk_tck,
        "devices": devices, "ifaces": ifaces, "roles": Value::Object(roles),
    });
    if let Some((logical_bytes, dir)) = logical {
        let key = match dir {
            Direction::Write => "write_bytes",
            Direction::Read => "read_bytes",
        };
        // the physical bytes over every named device; one reset or unavailable device leaves no verdict
        let mut physical: Option<u64> = Some(0);
        if let Some(m) = out["devices"].as_object() {
            for v in m.values() {
                physical = match (physical, v.get(key).and_then(Value::as_u64)) {
                    (Some(p), Some(n)) => Some(p.saturating_add(n)),
                    _ => None,
                };
            }
        }
        let rec = match physical {
            Some(p) if logical_bytes > 0 => {
                #[allow(clippy::cast_precision_loss)]
                let ratio = p as f64 / logical_bytes as f64;
                let within = (1.0..=1.0 + epsilon).contains(&ratio);
                json!({"direction": key, "logical_bytes": logical_bytes, "physical_bytes": p, "ratio": ratio,
                       "epsilon": epsilon, "verdict": if within { "within" } else { "outside" }})
            }
            _ => json!({"direction": key, "logical_bytes": logical_bytes,
                        "verdict": "unavailable", "why": "a device counter reset or was unavailable, or no logical bytes"}),
        };
        out["reconciliation"] = rec;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISKSTATS: &str = "\
 259       0 nvme0n1 1000 5 2048 300 2000 7 4096 400 0 900 700 0 0 0 0 10 20
 259       1 nvme1n1 10 0 80 1 20 0 160 2 0 33 3 0 0 0 0
   8       0 sda 1 2 3 4 5 6 7 8 9 10 11
   8      16 sdb 1 2 3
";
    const NET_DEV: &str = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  123456     100    0    0    0     0          0         0   123456     100    0    0    0     0       0          0
  ens5: 9876543210 7000000 1 2 0 0 0 0 1234567890 6000000 3 4 0 0 0 0
";

    #[test]
    fn diskstats_bytes_are_sectors_times_512() {
        // the 18-field form (with discard and flush) and the 14-field form both parse
        assert_eq!(
            disk(DISKSTATS, "nvme0n1"),
            Some(Disk {
                reads: 1000,
                read_bytes: 2048 * 512,
                writes: 2000,
                write_bytes: 4096 * 512,
                io_ms: 900
            })
        );
        assert_eq!(disk(DISKSTATS, "nvme1n1").unwrap().write_bytes, 160 * 512);
        // absent and malformed are None (unavailable), never zero
        assert_eq!(disk(DISKSTATS, "nvme9n1"), None);
        // the minimal 14-field form (no discard or flush fields) parses
        assert_eq!(disk(DISKSTATS, "sda").unwrap().io_ms, 10);
        assert_eq!(disk(DISKSTATS, "sdb"), None, "too few fields for field 13");
    }

    #[test]
    fn net_dev_fields_are_read_by_position() {
        let n = nic(NET_DEV, "ens5").unwrap();
        assert_eq!(
            (n.rx_bytes, n.rx_packets, n.rx_errs, n.rx_drop),
            (9_876_543_210, 7_000_000, 1, 2)
        );
        assert_eq!(
            (n.tx_bytes, n.tx_packets, n.tx_errs, n.tx_drop),
            (1_234_567_890, 6_000_000, 3, 4)
        );
        assert_eq!(nic(NET_DEV, "lo").unwrap().tx_bytes, 123_456);
        assert_eq!(nic(NET_DEV, "eth9"), None);
        assert_eq!(
            nic("  ens5: 1 2 3\n", "ens5"),
            None,
            "short line is unavailable"
        );
    }

    #[test]
    fn proc_stat_comm_may_hold_spaces_and_parentheses() {
        // fields 3..=20 after the comm: state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt
        // utime(14) stime(15) cutime cstime priority nice num_threads(20)
        let stat =
            "4242 (tikv (worker) x) S 1 4242 4242 0 -1 4194560 10 0 0 0 1500 250 0 0 20 0 37 0 99";
        assert_eq!(
            proc_cpu(stat),
            Some(ProcCpu {
                comm: "tikv (worker) x".into(),
                utime: 1500,
                stime: 250,
                threads: 37
            })
        );
        assert_eq!(
            proc_cpu("4242 (x) S 1"),
            None,
            "truncated stat is unavailable"
        );
    }

    #[test]
    fn status_rss_and_hwm_in_kib() {
        let s = "Name:\tnv-stx-storage\nVmHWM:\t  204800 kB\nVmRSS:\t  102400 kB\nThreads:\t8\n";
        assert_eq!(proc_mem(s), (Some(102_400), Some(204_800)));
        assert_eq!(
            proc_mem("Name:\tkthread\n"),
            (None, None),
            "kernel threads have no Vm lines"
        );
    }

    fn snap(t: f64, write_bytes: u64, pids: &[u32], utime: u64) -> Value {
        json!({"schema": SNAPSHOT, "boottime_s": t,
               "devices": {"nvme1n1": {"reads": 0, "read_bytes": 0, "writes": 1, "write_bytes": write_bytes, "io_ms": 0}},
               "ifaces": {"ens5": {"rx_bytes": 0, "rx_packets": 0, "rx_errs": 0, "rx_drop": 0,
                                   "tx_bytes": 100, "tx_packets": 1, "tx_errs": 0, "tx_drop": 0}},
               "roles": {"nv-stx-storage": {"pids": pids, "utime_ticks": utime, "stime_ticks": 10, "threads": 4,
                                            "rss_kib": 1000, "hwm_kib": 2000}}})
    }

    #[test]
    fn delta_gives_bytes_rates_and_cpu_seconds() {
        let d = delta(
            &snap(10.0, 0, &[7], 100),
            &snap(12.0, 4096, &[7], 300),
            Some(100),
            None,
            0.05,
        )
        .unwrap();
        assert_eq!(d["interval_s"], json!(2.0));
        assert_eq!(d["devices"]["nvme1n1"]["write_bytes"], json!(4096));
        assert_eq!(d["devices"]["nvme1n1"]["write_bytes_per_s"], json!(2048.0));
        assert_eq!(d["roles"]["nv-stx-storage"]["cpu_ticks"], json!(200));
        assert_eq!(d["roles"]["nv-stx-storage"]["cpu_s"], json!(2.0));
        assert_eq!(d["roles"]["nv-stx-storage"]["cpu_cores"], json!(1.0));
        // without CLK_TCK the CPU stays in ticks: no assumed 100
        let d = delta(
            &snap(10.0, 0, &[7], 100),
            &snap(12.0, 4096, &[7], 300),
            None,
            None,
            0.05,
        )
        .unwrap();
        assert!(d["roles"]["nv-stx-storage"].get("cpu_s").is_none());
    }

    /// DENY: a counter that went backwards is `reset`, never negative or wrapped; PRESERVE: the others still differ.
    #[test]
    fn a_backwards_counter_is_reset_and_never_negative() {
        let d = delta(
            &snap(10.0, 9000, &[7], 100),
            &snap(12.0, 4096, &[7], 300),
            None,
            None,
            0.05,
        )
        .unwrap();
        assert_eq!(d["devices"]["nvme1n1"]["write_bytes"], json!("reset"));
        assert!(d["devices"]["nvme1n1"].get("write_bytes_per_s").is_none());
        assert_eq!(d["devices"]["nvme1n1"]["writes"], json!(0));
        let r = delta(
            &snap(10.0, 9000, &[7], 100),
            &snap(12.0, 4096, &[7], 300),
            None,
            Some((4096, Direction::Write)),
            0.05,
        )
        .unwrap();
        assert_eq!(r["reconciliation"]["verdict"], json!("unavailable"));
    }

    #[test]
    fn missing_counters_are_unavailable_and_new_processes_are_restarted() {
        let mut a = snap(12.0, 4096, &[8], 300);
        a["devices"]["nvme1n1"] = unavailable("device absent or its line malformed");
        let d = delta(&snap(10.0, 0, &[7], 100), &a, Some(100), None, 0.05).unwrap();
        assert!(d["devices"]["nvme1n1"].get("unavailable").is_some(), "{d}");
        assert_eq!(d["roles"]["nv-stx-storage"]["restarted"], json!(true));
        assert!(d["roles"]["nv-stx-storage"].get("cpu_ticks").is_none());
        // the interval needs an increasing boottime
        let d = delta(
            &snap(12.0, 0, &[7], 100),
            &snap(12.0, 1, &[7], 100),
            None,
            None,
            0.05,
        )
        .unwrap();
        assert!(d["interval_s"].get("unavailable").is_some());
        assert!(delta(&json!({}), &snap(1.0, 0, &[7], 0), None, None, 0.05).is_err());
    }

    /// DENY/PRESERVE: the ratio is within [1, 1 + ε] or it is reported outside, never adjusted.
    #[test]
    fn reconciliation_reports_the_ratio_and_its_verdict() {
        let gib = 1u64 << 30;
        let r = |phys: u64| {
            delta(
                &snap(10.0, 0, &[7], 1),
                &snap(20.0, phys, &[7], 1),
                None,
                Some((gib, Direction::Write)),
                0.05,
            )
            .unwrap()["reconciliation"]
                .clone()
        };
        assert_eq!(r(gib)["verdict"], json!("within"));
        assert_eq!(r(gib + gib / 50)["verdict"], json!("within"));
        let out = r(gib + gib / 5);
        assert_eq!(out["verdict"], json!("outside"));
        assert_eq!(out["physical_bytes"], json!(gib + gib / 5));
        assert_eq!(
            r(gib / 2)["verdict"],
            json!("outside"),
            "fewer physical than logical is not within"
        );
    }

    #[test]
    fn names_must_be_plain_and_roles_fit_comm() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert!(
            check_names(
                &s(&["nvme1n1"]),
                &s(&["ens5"]),
                &s(&["nv-stx-storage", "tikv-server"])
            )
            .is_ok()
        );
        assert!(check_names(&s(&["../sda"]), &[], &[]).is_err());
        assert!(
            check_names(&[], &[], &s(&["nv-stx-provider-cp-023"])).is_err(),
            "longer than comm"
        );
    }

    /// A snapshot of a fixture `/proc`: named things found, missing ones explicit, a role summed over its pids.
    #[test]
    fn snapshot_of_a_fixture_proc_tree() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-counters-fixture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = dir.join("proc");
        for d in ["41", "42", "43", "net"] {
            std::fs::create_dir_all(p.join(d)).unwrap();
        }
        std::fs::write(p.join("uptime"), "1234.50 99.0\n").unwrap();
        std::fs::write(p.join("diskstats"), DISKSTATS).unwrap();
        std::fs::write(p.join("net").join("dev"), NET_DEV).unwrap();
        let stat = |c: &str, u: u64| format!("1 ({c}) S 1 1 1 0 -1 0 0 0 0 0 {u} 5 0 0 20 0 3 0 9");
        std::fs::write(p.join("41/stat"), stat("nv-stx-storage", 100)).unwrap();
        std::fs::write(p.join("42/stat"), stat("nv-stx-storage", 50)).unwrap();
        std::fs::write(p.join("43/stat"), stat("tikv-server", 7)).unwrap();
        for n in ["41", "42"] {
            std::fs::write(
                p.join(n).join("status"),
                "VmHWM:\t 300 kB\nVmRSS:\t 200 kB\n",
            )
            .unwrap();
        }
        let v = |x: &[&str]| x.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let s = snapshot(
            &Root(dir.clone()),
            &v(&["nvme0n1", "nvme7n1"]),
            &v(&["ens5", "eth9"]),
            &v(&["nv-stx-storage", "pd-server"]),
        );
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(s["boottime_s"], json!(1234.5));
        assert_eq!(s["devices"]["nvme0n1"]["write_bytes"], json!(4096 * 512));
        assert!(
            s["devices"]["nvme7n1"].get("unavailable").is_some(),
            "never 0"
        );
        assert_eq!(s["ifaces"]["ens5"]["tx_bytes"], json!(1_234_567_890));
        assert!(s["ifaces"]["eth9"].get("unavailable").is_some());
        let st = &s["roles"]["nv-stx-storage"];
        assert_eq!(st["pids"], json!([41, 42]));
        assert_eq!(st["utime_ticks"], json!(150));
        assert_eq!(st["threads"], json!(6));
        assert_eq!(st["rss_kib"], json!(400));
        assert_eq!(st["hwm_kib"], json!(300));
        assert_eq!(s["roles"]["pd-server"], json!({"absent": true}));
    }

    /// The independent oracle: the kernel's own disk counters move by at least what this test writes and syncs
    /// (4 MiB under the target directory, on a block device, not tmpfs). Summed over every diskstats line, so the
    /// backing device is included whatever it is; other activity can only add.
    #[test]
    fn the_kernel_counters_see_a_synced_write() {
        use std::io::Write;
        let root = Root(std::path::PathBuf::from("/"));
        let all: Vec<String> = std::fs::read_to_string("/proc/diskstats")
            .unwrap()
            .lines()
            .filter_map(|l| l.split_whitespace().nth(2).map(str::to_owned))
            .collect();
        assert!(!all.is_empty(), "a Linux host has block devices");
        let before = snapshot(&root, &all, &[], &[]);
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/nvstx-counters-oracle");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("w-{}", std::process::id()));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&vec![0x5Au8; 4 << 20]).unwrap();
        f.sync_all().unwrap();
        drop(f);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let after = snapshot(&root, &all, &[], &[]);
        std::fs::remove_file(&path).ok();
        let d = delta(&before, &after, None, None, 0.0).unwrap();
        let written: u64 = d["devices"]
            .as_object()
            .unwrap()
            .values()
            .filter_map(|v| v.get("write_bytes").and_then(Value::as_u64))
            .sum();
        assert!(
            written >= 4 << 20,
            "the kernel saw {written} bytes written for a 4 MiB synced write"
        );
    }
}
