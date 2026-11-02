//! `snapshot`, `snapdiff` and `clock-preflight` (WP-D0-01 in its generic-EC2 form, lane nv-stx2, 3 November 2026):
//! the read-only host baseline and its before/after comparison, and the clock gate that no TLS, enrollment or
//! credential step may pass before (OD-CON-22 on the generic host).
//!
//! A snapshot holds no hostname, IP address or MAC address: every token that looks like one becomes `<addr>` (its
//! prefix length is kept, which says nothing about the host), and listeners keep only protocol, port and process.
//! Raw host facts only: never a run record and no CT claim (as the rest of host-facts).

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// The sections a snapshot records, in order.
pub(crate) const SECTIONS: [&str; 7] = [
    "listeners",
    "addr",
    "route",
    "mounts",
    "units",
    "procs",
    "libs",
];
/// The sections whose change fails the "the probe changed nothing" check (DEV-0 WP-D0-01's verification: addresses,
/// routes, mounts, running units and listeners). `procs` and `libs` are the baseline's inventory (task 8): processes
/// come and go on any host (timers, cron, other users), so their changes are reported beside the gate, never in it.
pub(crate) const GATE_SECTIONS: [&str; 5] = ["listeners", "addr", "route", "mounts", "units"];

/// True for a token that is, or carries, an IPv4 or IPv6 address or a MAC address.
fn is_addr_like(t: &str) -> bool {
    let core = t
        .split('/')
        .next()
        .unwrap_or(t)
        .trim_matches(|c| c == '[' || c == ']' || c == ',');
    if core.is_empty() {
        return false;
    }
    let v4 = {
        let p: Vec<&str> = core.split('.').collect();
        p.len() == 4
            && p.iter()
                .all(|x| !x.is_empty() && x.len() <= 3 && x.bytes().all(|b| b.is_ascii_digit()))
    };
    let hexcolon = core.contains(':')
        && core.split(':').count() >= 3
        && core
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'%' || b.is_ascii_alphanumeric())
        && core.split(':').all(|x| x.len() <= 4 || x.contains('%'));
    v4 || hexcolon
}

/// One token with any address replaced; a `/prefixlen` suffix is kept. A dotted quad embedded in a longer token
/// (`10.0.9.2:/export`, `src=10.0.4.17`) is replaced in place.
fn redact_token(t: &str) -> String {
    if is_addr_like(t) {
        return match t.split_once('/') {
            Some((_, plen)) if plen.bytes().all(|b| b.is_ascii_digit()) => format!("<addr>/{plen}"),
            _ => "<addr>".to_owned(),
        };
    }
    // embedded IPv4: every maximal run of digits and dots that is a dotted quad
    let mut out = String::with_capacity(t.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        let p: Vec<&str> = run.split('.').collect();
        let quad = p.len() == 4 && p.iter().all(|x| !x.is_empty() && x.len() <= 3);
        out.push_str(if quad { "<addr>" } else { run.as_str() });
        run.clear();
    };
    for c in t.chars() {
        if c.is_ascii_digit() || c == '.' {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// A line with every address-like token replaced (`key=value` options are split on `=` and `,` first).
pub(crate) fn redact_line(l: &str) -> String {
    l.split_whitespace()
        .map(|w| {
            w.split(',')
                .map(|kv| match kv.split_once('=') {
                    Some((k, v)) => format!("{k}={}", redact_token(v)),
                    None => redact_token(kv),
                })
                .collect::<Vec<_>>()
                .join(",")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `ss -tulpnH` lines to `<netid> <port> <process>`: the local address is dropped, the peer is always `*` for a
/// listener, and the process keeps only its name (no pid or fd).
pub(crate) fn listeners(ss: &str) -> BTreeSet<String> {
    ss.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let netid = *f.first()?;
            let local = *f.get(4)?;
            let port = local.rsplit(':').next()?;
            let proc_ = l
                .split("((\"")
                .nth(1)
                .and_then(|r| r.split('"').next())
                .unwrap_or("-");
            Some(format!("{netid} {port} {proc_}"))
        })
        .collect()
}

/// `ip -br addr` lines to `<iface> <state> </plen>...` (no address).
pub(crate) fn addrs(ip: &str) -> BTreeSet<String> {
    ip.lines()
        .map(redact_line)
        .filter(|l| !l.is_empty())
        .collect()
}

/// Any other command output: every line redacted, empty lines dropped.
pub(crate) fn redacted_lines(out: &str) -> BTreeSet<String> {
    out.lines()
        .map(redact_line)
        .filter(|l| !l.trim().is_empty())
        .collect()
}

/// `systemctl list-units … --no-legend --plain` to unit names.
pub(crate) fn units(out: &str) -> BTreeSet<String> {
    out.lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect()
}

/// A section as JSON: its lines, or `{unavailable: why}`.
fn section(lines: Result<BTreeSet<String>, String>) -> Value {
    match lines {
        Ok(l) => json!({"lines": l.into_iter().collect::<Vec<_>>()}),
        Err(why) => json!({"unavailable": why}),
    }
}

/// The process inventory and our own uid's shared libraries from `/proc` (others' maps need root: recorded as such).
fn procs_and_libs(
    proc_root: &std::path::Path,
) -> (BTreeSet<String>, Result<BTreeSet<String>, String>) {
    let me = std::fs::read_to_string(proc_root.join("self/status"))
        .ok()
        .and_then(|s| uid_of(&s));
    let mut names = BTreeSet::new();
    let mut libs = BTreeSet::new();
    let mut others = 0usize;
    if let Ok(rd) = std::fs::read_dir(proc_root) {
        for e in rd.flatten() {
            let n = e.file_name();
            let Some(pid) = n.to_str().filter(|s| s.bytes().all(|b| b.is_ascii_digit())) else {
                continue;
            };
            let base = proc_root.join(pid);
            if let Ok(c) = std::fs::read_to_string(base.join("comm")) {
                names.insert(c.trim().to_owned());
            }
            let uid = std::fs::read_to_string(base.join("status"))
                .ok()
                .and_then(|s| uid_of(&s));
            if uid.is_some() && uid == me {
                if let Ok(m) = std::fs::read_to_string(base.join("maps")) {
                    for l in m.lines() {
                        if let Some(p) = l.split_whitespace().nth(5).filter(|p| p.contains(".so")) {
                            libs.insert(p.to_owned());
                        }
                    }
                }
            } else {
                others += 1;
            }
        }
    }
    let libs = if libs.is_empty() && others > 0 {
        Err(format!(
            "no readable maps (other users' {others} processes need root)"
        ))
    } else {
        Ok(libs)
    };
    (names, libs)
}

fn uid_of(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|u| u.parse().ok())
}

/// A tool runner: the program and its arguments to its stdout, or why it gave none.
pub(crate) type ToolRunner<'a> = &'a dyn Fn(&str, &[&str]) -> Result<String, String>;

/// Takes the snapshot with `run` (the tool runner) and the `/proc` root.
pub(crate) fn take(run: ToolRunner<'_>, proc_root: &std::path::Path) -> Value {
    let (procs, libs) = procs_and_libs(proc_root);
    let mut s = BTreeMap::new();
    s.insert(
        "listeners",
        section(run("ss", &["-tulpnH"]).map(|o| listeners(&o))),
    );
    s.insert(
        "addr",
        section(run("ip", &["-br", "addr"]).map(|o| addrs(&o))),
    );
    s.insert(
        "route",
        section(run("ip", &["route"]).map(|o| redacted_lines(&o))),
    );
    s.insert(
        "mounts",
        section(
            run("findmnt", &["-rn", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS"])
                .map(|o| redacted_lines(&o)),
        ),
    );
    s.insert(
        "units",
        section(
            run(
                "systemctl",
                &[
                    "list-units",
                    "--type=service",
                    "--state=running",
                    "--no-legend",
                    "--plain",
                ],
            )
            .map(|o| units(&o)),
        ),
    );
    s.insert("procs", section(Ok(procs)));
    s.insert("libs", section(libs));
    json!({"kind": "nv-stx.d0-01.raw-host-snapshot", "sections": s})
}

/// Per section, the lines added and removed between two snapshots. A section unavailable on either side is listed
/// as such and counts as a difference (a baseline that could not be taken proves nothing).
pub(crate) fn diff(a: &Value, b: &Value) -> Value {
    let mut out = BTreeMap::new();
    for name in SECTIONS {
        let get = |v: &Value| -> Option<BTreeSet<String>> {
            v["sections"][name]["lines"].as_array().map(|l| {
                l.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
        };
        match (get(a), get(b)) {
            (Some(x), Some(y)) => {
                let added: Vec<&String> = y.difference(&x).collect();
                let removed: Vec<&String> = x.difference(&y).collect();
                if !added.is_empty() || !removed.is_empty() {
                    out.insert(name, json!({"added": added, "removed": removed}));
                }
            }
            _ => {
                out.insert(
                    name,
                    json!({"unavailable": "a side has no lines for this section"}),
                );
            }
        }
    }
    let changed = out.keys().filter(|k| GATE_SECTIONS.contains(k)).count();
    let inventory: Vec<&&str> = out.keys().filter(|k| !GATE_SECTIONS.contains(k)).collect();
    json!({"kind": "nv-stx.d0-01.raw-host-snapdiff", "changed": changed, "gate_sections": GATE_SECTIONS,
           "inventory_changed": inventory, "sections": out})
}

/// The clock gate on `chronyc -c tracking` output (CSV): passes only with leap `Normal` and |offset| ≤ `max_s`.
pub(crate) fn clock_preflight(csv: Option<&str>, max_s: f64) -> Value {
    let Some(csv) = csv else {
        return json!({"ok": false, "why": "chronyc unavailable: the clock cannot be shown in bounds"});
    };
    let Some((_, off, leap)) = super::sys::parse_chrony_tracking(csv) else {
        return json!({"ok": false, "why": "chronyc output not understood"});
    };
    let Ok(offset) = off.trim().parse::<f64>() else {
        return json!({"ok": false, "why": format!("offset {off:?} is not a number")});
    };
    let leap = leap.trim().to_owned();
    let mut why = Vec::new();
    if leap != "Normal" {
        why.push(format!(
            "leap status {leap:?} is not Normal (not synchronised)"
        ));
    }
    if offset.abs() > max_s {
        why.push(format!("|offset| {:.6} s > {max_s} s", offset.abs()));
    }
    json!({"ok": why.is_empty(), "offset_s": offset, "leap": leap, "max_offset_s": max_s, "why": why})
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The redaction oracle is a regex written here, independent of `is_addr_like`: no IPv4, IPv6 (two or more
    /// colon groups of hex) or MAC address may survive.
    fn leaks(s: &str) -> Vec<String> {
        let re = regex::Regex::new(
            r"\b\d{1,3}(\.\d{1,3}){3}\b|\b[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{0,4}){2,7}\b|\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b",
        )
        .unwrap();
        re.find_iter(s).map(|m| m.as_str().to_owned()).collect()
    }

    #[test]
    fn snapshot_sections_carry_no_address() {
        let ss = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\n\
                  tcp LISTEN 0 4096 [::]:9000 [::]:* users:((\"minio\",pid=9,fd=7))\n\
                  udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=5,fd=13))\n";
        let l = listeners(ss);
        assert!(
            l.contains("tcp 22 sshd")
                && l.contains("tcp 9000 minio")
                && l.contains("udp 53 systemd-resolve")
        );
        let ip =
            "lo UNKNOWN 127.0.0.1/8 ::1/128\nens5 UP 10.0.4.17/24 fe80::4f2:1aff:fe3b:9c01/64\n";
        let a = addrs(ip);
        assert!(a.contains("ens5 UP <addr>/24 <addr>/64"), "{a:?}");
        let route = "default via 10.0.4.1 dev ens5 proto dhcp src 10.0.4.17 metric 100\n\
                     10.0.4.0/24 dev ens5 proto kernel scope link src 10.0.4.17\n";
        let r = redacted_lines(route);
        assert!(
            r.contains("default via <addr> dev ens5 proto dhcp src <addr> metric 100"),
            "{r:?}"
        );
        let mounts = "/mnt/nfs 10.0.9.2:/export nfs4 rw,addr=10.0.9.2,clientaddr=10.0.4.17\n/ /dev/nvme0n1p1 ext4 rw\n";
        let m = redacted_lines(mounts);
        let link = "ens5 UP 02:4f:aa:10:9c:01 <BROADCAST,MULTICAST,UP>\n";
        let all = [l, a, r, m, redacted_lines(link)]
            .iter()
            .flat_map(|s| s.iter().cloned())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(leaks(&all), Vec::<String>::new(), "{all}");
        // PRESERVE: what the baseline needs survives (interfaces, devices, mount points, ports)
        for keep in [
            "ens5",
            "dev ens5",
            "/mnt/nfs",
            "nfs4",
            "/dev/nvme0n1p1",
            "22",
            "9000",
        ] {
            assert!(all.contains(keep), "{keep} lost: {all}");
        }
    }

    #[test]
    fn snapdiff_reports_a_new_listener_and_mount_and_nothing_for_identical_snapshots() {
        let mk = |listen: &[&str], mounts: &[&str]| {
            let mut s = serde_json::Map::new();
            for name in SECTIONS {
                s.insert(name.to_owned(), json!({"lines": []}));
            }
            s.insert("listeners".to_owned(), json!({"lines": listen}));
            s.insert("mounts".to_owned(), json!({"lines": mounts}));
            json!({"sections": s})
        };
        let before = mk(&["tcp 22 sshd"], &["/ <addr> ext4 rw"]);
        let after = mk(
            &["tcp 22 sshd", "tcp 9000 minio"],
            &["/ <addr> ext4 rw", "/mnt/a /dev/nvme1n1 xfs rw"],
        );
        let d = diff(&before, &after);
        assert_eq!(d["changed"], 2, "{d}");
        assert_eq!(
            d["sections"]["listeners"]["added"],
            json!(["tcp 9000 minio"])
        );
        assert_eq!(
            d["sections"]["mounts"]["added"],
            json!(["/mnt/a /dev/nvme1n1 xfs rw"])
        );
        // PRESERVE: identical snapshots differ in nothing
        assert_eq!(diff(&before, &before.clone())["changed"], 0);
        // a section that could not be taken is never a clean comparison
        let mut broken = before.clone();
        broken["sections"]["units"] = json!({"unavailable": "systemctl absent"});
        assert_eq!(diff(&before, &broken)["changed"], 1);
        // process churn (the shared workstation's real run: 8 processes in 60 s) is inventory, reported but never the
        // gate; a section of the gate that changes still fails
        let mut churn = before.clone();
        churn["sections"]["procs"] = json!({"lines": ["cron"]});
        let d = diff(&before, &churn);
        assert_eq!(d["changed"], 0, "{d}");
        assert_eq!(d["inventory_changed"], json!(["procs"]));
        assert!(d["sections"]["procs"]["added"].is_array());
    }

    /// Volatile values never reach a snapshot, so they cannot make two baselines differ: listeners drop pid and fd,
    /// and the process section holds names only.
    #[test]
    fn volatile_fields_are_not_recorded() {
        let a =
            listeners("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\n");
        let b =
            listeners("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=99999,fd=4))\n");
        assert_eq!(a, b);
    }

    #[test]
    fn the_clock_gate_passes_only_a_synchronised_clock_within_its_bound() {
        // chronyc -c tracking: ref id, ref name, stratum, ref time, system time offset, …, leap status (field 13)
        let csv = |off: &str, leap: &str| {
            format!(
                "A9FEA97B,169.254.169.123,4,1730592000.1,{off},0.0,0.1,1.2,0.0,0.0,0.001,0.0002,64.0,{leap}\n"
            )
        };
        assert_eq!(
            clock_preflight(Some(&csv("0.000120", "Normal")), 0.25)["ok"],
            true
        );
        assert_eq!(
            clock_preflight(Some(&csv("-0.100000", "Normal")), 0.25)["ok"],
            true
        );
        let far = clock_preflight(Some(&csv("0.400000", "Normal")), 0.25);
        assert_eq!(far["ok"], false);
        assert!(far["why"][0].as_str().unwrap().contains("> 0.25"));
        let unsync = clock_preflight(Some(&csv("0.000100", "Not synchronised")), 0.25);
        assert_eq!(unsync["ok"], false);
        assert!(unsync["why"][0].as_str().unwrap().contains("not Normal"));
        assert_eq!(clock_preflight(None, 0.25)["ok"], false);
        assert_eq!(clock_preflight(Some("garbage"), 0.25)["ok"], false);
    }
}
