//! `snapshot`, `snapdiff` and `clock-preflight` (WP-D0-01 in its generic-EC2 form, lane nv-stx2, 3 November 2026):
//! the read-only host baseline and its before/after comparison, and the clock gate that no TLS, enrollment or
//! credential step may pass before (OD-CON-22 on the generic host). The clock gate reads chrony where chronyc is
//! installed and ntpsec's `ntpq -c rv` where it is not (the fsp01 BF3; lane nv-stx2, 4 November 2026).
//!
//! A snapshot holds no IP address, MAC address or EC2 private DNS name (`ip-a-b-c-d`): every token that looks like one
//! becomes `<addr>` (its prefix length is kept, which says nothing about the host), and listeners keep only protocol,
//! port and process. Other host names are not recognised. The no-hostname guarantee rests on the sections read:
//! none reads the hostname, `/etc/hosts` or DNS names. A process command line or a network mount source that names
//! another host by name would keep that name (nv-stx7's review of #436).
//! Raw host facts only: never a run record and no CT claim (as the rest of host-facts).

use crate::Tool;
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
    redact_ec2_names(&out)
}

/// EC2's private DNS names carry the address with dashes (`ip-10-0-4-17`, `ip-10-0-4-17.ec2.internal`): the
/// `ip-a-b-c-d` part becomes `<addr>` (nv-stx7's review of #436). Other host names are not recognised, so the
/// no-hostname guarantee rests on the sections a snapshot reads (see the module doc).
fn redact_ec2_names(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut copied = 0;
    while i + 3 <= b.len() {
        let starts_word = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        if starts_word && &b[i..i + 3] == b"ip-" {
            // four groups of 1-3 digits joined by '-', not followed by another digit
            let mut j = i + 3;
            let mut groups = 0;
            loop {
                let g0 = j;
                while j < b.len() && b[j].is_ascii_digit() && j - g0 < 4 {
                    j += 1;
                }
                let len = j - g0;
                if !(1..=3).contains(&len) {
                    groups = 0;
                    break;
                }
                groups += 1;
                if groups == 4 || j >= b.len() || b[j] != b'-' {
                    break;
                }
                j += 1;
            }
            if groups == 4 && (j >= b.len() || !b[j].is_ascii_digit()) {
                out.push_str(&s[copied..i]);
                out.push_str("<addr>");
                copied = j;
                i = j;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&s[copied..]);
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

/// chrony's reference ID when it serves its own local clock (`local` directive, 127.127.1.1): it follows no source.
const CHRONY_LOCAL_REF_ID: &str = "7F7F0101";
/// A stratum this high is a local reference or an unsynchronised server (16), never a real time source.
const MAX_STRATUM: u32 = 10;

/// The clock gate on `chronyc -c tracking` output (CSV, 0-based fields: 0 reference ID, 2 stratum, 4 system time
/// offset, 10 root delay, 11 root dispersion, 13 leap status). It passes only when all of these hold:
/// - leap is `Normal`;
/// - the clock follows a real source: not chrony's local reference, and stratum below 10;
/// - the worst-case error |offset| + root dispersion + root delay / 2 is at most `max_s`. This is chrony's own
///   bound on the distance from the source's true time, not the offset alone (nv-stx7's review of #436).
pub(crate) fn clock_preflight(csv: Option<&str>, max_s: f64) -> Value {
    let Some(csv) = csv else {
        return json!({"ok": false, "why": "chronyc unavailable: the clock cannot be shown in bounds"});
    };
    let f: Vec<&str> = csv.trim().split(',').map(str::trim).collect();
    if f.len() < 14 {
        return json!({"ok": false, "why": "chronyc output not understood"});
    }
    let num = |i: usize, name: &str| -> Result<f64, String> {
        f[i].parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .ok_or_else(|| format!("{name} {:?} is not a number", f[i]))
    };
    let (offset, delay, dispersion) = match (
        num(4, "offset"),
        num(10, "root delay"),
        num(11, "root dispersion"),
    ) {
        (Ok(o), Ok(d), Ok(p)) => (o, d, p),
        (o, d, p) => {
            let why: Vec<String> = [o, d, p].into_iter().filter_map(Result::err).collect();
            return json!({"ok": false, "why": why});
        }
    };
    let ref_id = f[0].to_ascii_uppercase();
    let stratum = f[2].parse::<u32>().ok();
    let leap = f[13].to_owned();
    let max_error = offset.abs() + dispersion.abs() + delay.abs() / 2.0;
    let mut why = Vec::new();
    if leap != "Normal" {
        why.push(format!(
            "leap status {leap:?} is not Normal (not synchronised)"
        ));
    }
    if ref_id == CHRONY_LOCAL_REF_ID {
        why.push(format!(
            "reference ID {ref_id} is chrony's local clock: it follows no time source"
        ));
    }
    match stratum {
        Some(s) if s < MAX_STRATUM => {}
        Some(s) => why.push(format!(
            "stratum {s} >= {MAX_STRATUM}: not a real time source"
        )),
        None => why.push(format!("stratum {:?} is not a number", f[2])),
    }
    if max_error > max_s {
        why.push(format!(
            "worst-case error {max_error:.6} s (|offset| {:.6} + root dispersion {:.6} + root delay/2 {:.6}) > {max_s} s",
            offset.abs(),
            dispersion.abs(),
            delay.abs() / 2.0
        ));
    }
    json!({"ok": why.is_empty(), "offset_s": offset, "root_delay_s": delay, "root_dispersion_s": dispersion,
           "max_error_s": max_error, "stratum": stratum, "ref_id": ref_id, "leap": leap, "max_offset_s": max_s,
           "why": why})
}

/// ntpd reference IDs that name no real time source: still starting (`INIT`), stepping (`STEP`), or the local clock,
/// with or without the dots some ntpq builds print.
const NTPD_NO_SOURCE_REF_IDS: [&str; 6] = ["INIT", ".INIT.", "STEP", ".STEP.", "LOCL", ".LOCL."];

/// The clock gate on ntpsec's `ntpq -n -c rv` system variables (the fsp01 BF3 runs ntpsec 1.2.2 and no chrony; lane
/// nv-stx2, DCR-13, 4 November 2026). Only `key=value` tokens are read: the output is split on whitespace and commas
/// and the first value of each key is kept. A quoted value with a space (`version="ntpd ntpsec-1.2.2"`) splits into
/// stray tokens, which is harmless because the gate reads none of them. The free-text status words are never read:
/// ntpsec 1.2.2 prints `sync_unspec` both when synchronised and when not (window 20261104-dcr13). It passes only when
/// all of these hold:
/// - `leap` is `00` (`11` is unsynchronised; `01`/`10`, a leap second pending, is refused as the chrony gate refuses
///   anything but `Normal`);
/// - `stratum` is below 10 and `peer` (the system peer's association ID) is non-zero, so a source is selected;
/// - `refid` names a real source: not `INIT`, `STEP`, `LOCL`, `.LOCL.`, empty or a `127.127.` local refclock;
/// - the worst-case error |offset| + rootdisp + rootdelay / 2 is at most `max_s`. ntpq prints the three in
///   milliseconds.
pub(crate) fn clock_preflight_ntpsec(rv: Option<&str>, max_s: f64) -> Value {
    let Some(rv) = rv else {
        return json!({"ok": false, "source": "ntpsec",
                      "why": ["ntpq unavailable or failed: the clock cannot be shown in bounds"]});
    };
    let mut kv: BTreeMap<&str, &str> = BTreeMap::new();
    for tok in rv.split(|c: char| c.is_whitespace() || c == ',') {
        if let Some((k, v)) = tok.split_once('=') {
            kv.entry(k).or_insert(v);
        }
    }
    let get = |k: &str| kv.get(k).copied();
    let mut why = Vec::new();
    let leap = get("leap");
    match leap {
        Some("00") => {}
        Some(l) => why.push(format!(
            "leap {l:?} is not 00 (11: not synchronised; 01 or 10: a leap second pending)"
        )),
        None => why.push("no leap field: ntpd's state is not shown".to_owned()),
    }
    let stratum = get("stratum").and_then(|s| s.parse::<u32>().ok());
    match stratum {
        Some(s) if s < MAX_STRATUM => {}
        Some(s) => why.push(format!(
            "stratum {s} >= {MAX_STRATUM}: not a real time source"
        )),
        None => why.push(format!("stratum {:?} is not a number", get("stratum"))),
    }
    let peer = get("peer").and_then(|s| s.parse::<u64>().ok());
    match peer {
        Some(p) if p != 0 => {}
        Some(_) => why.push("peer 0: ntpd has selected no system peer".to_owned()),
        None => why.push(format!("peer {:?} is not a number", get("peer"))),
    }
    let ref_id = get("refid").unwrap_or("").to_owned();
    if ref_id.is_empty()
        || NTPD_NO_SOURCE_REF_IDS.contains(&ref_id.to_ascii_uppercase().as_str())
        || ref_id.starts_with("127.127.")
    {
        why.push(format!("refid {ref_id:?} names no real time source"));
    }
    let secs = |k: &str| -> Result<f64, String> {
        get(k)
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite())
            .map(|ms| ms / 1000.0)
            .ok_or_else(|| format!("{k} {:?} is not a number", get(k)))
    };
    let (offset, delay, dispersion) = match (secs("offset"), secs("rootdelay"), secs("rootdisp")) {
        (Ok(o), Ok(d), Ok(p)) => (Some(o), Some(d), Some(p)),
        (o, d, p) => {
            why.extend([o, d, p].into_iter().filter_map(Result::err));
            (None, None, None)
        }
    };
    let max_error = match (offset, delay, dispersion) {
        (Some(o), Some(d), Some(p)) => {
            let e = o.abs() + p.abs() + d.abs() / 2.0;
            if e > max_s {
                why.push(format!(
                    "worst-case error {e:.6} s (|offset| {:.6} + root dispersion {:.6} + root delay/2 {:.6}) > {max_s} s",
                    o.abs(),
                    p.abs(),
                    d.abs() / 2.0
                ));
            }
            Some(e)
        }
        _ => None,
    };
    json!({"ok": why.is_empty(), "source": "ntpsec", "offset_s": offset, "root_delay_s": delay,
           "root_dispersion_s": dispersion, "max_error_s": max_error, "stratum": stratum, "ref_id": ref_id,
           "peer": peer, "leap": leap, "max_offset_s": max_s, "why": why})
}

/// Which daemon's own state decides the clock gate.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ClockSource {
    Chrony,
    Ntpsec,
}

/// chrony is asked first. ntpd is asked only when chronyc is not installed at all: a chronyc that is installed but
/// fails, times out or cannot be spawned refuses through the chrony gate, never by falling back to another daemon.
pub(crate) fn pick_clock_source(chrony: &Tool) -> ClockSource {
    match chrony {
        Tool::Absent => ClockSource::Ntpsec,
        _ => ClockSource::Chrony,
    }
}

fn ran_ok(t: &Tool) -> Option<&str> {
    match t {
        Tool::Ran {
            code: Some(0),
            stdout,
            ..
        } => Some(stdout.as_str()),
        _ => None,
    }
}

/// `host-facts clock-preflight`: the chrony gate where chronyc is installed, else the ntpsec gate on `ntpq -n -c rv`.
/// `timedatectl` is never consulted: on the fsp01 BF3 it said `NTPSynchronized=yes` while ntpd was unsynchronised
/// (window 20261104-dcr13, 07:29Z). `run` is the tool runner (`run_tool` in `main`), injected so the tests can show
/// which tools were asked.
pub(crate) fn clock_preflight_cmd(run: &dyn Fn(&str, &[&str]) -> Tool, max_s: f64) -> Value {
    let chrony = run("chronyc", &["-c", "tracking"]);
    match pick_clock_source(&chrony) {
        ClockSource::Chrony => {
            let mut v = clock_preflight(ran_ok(&chrony), max_s);
            v["source"] = json!("chrony");
            v
        }
        ClockSource::Ntpsec => {
            let ntpq = run("ntpq", &["-n", "-c", "rv"]);
            if matches!(ntpq, Tool::Absent) {
                return json!({"ok": false, "source": "none",
                              "why": ["neither chronyc nor ntpq is installed: the clock cannot be shown in bounds"]});
            }
            clock_preflight_ntpsec(ran_ok(&ntpq), max_s)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The redaction oracle is a regex written here, independent of `is_addr_like`: no IPv4, IPv6 (two or more
    /// colon groups of hex) or MAC address may survive.
    fn leaks(s: &str) -> Vec<String> {
        let re = regex::Regex::new(
            r"\b\d{1,3}(\.\d{1,3}){3}\b|\b[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{0,4}){2,7}\b|\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b|\bip-\d{1,3}(-\d{1,3}){3}\b",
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
        // The MAC and its EUI-64 link-local come from the RFC 7042 documentation block (00-00-5E-00-53-00/24),
        // never from a capture (/check-security LOW-4 on #646).
        let ip =
            "lo UNKNOWN 127.0.0.1/8 ::1/128\nens5 UP 10.0.4.17/24 fe80::200:5eff:fe00:5301/64\n";
        // paired positive: the oracle sees the EUI-64 before redaction, so the empty result below is not vacuous
        assert!(
            leaks(ip).contains(&"fe80::200:5eff:fe00:5301".to_owned()),
            "{:?}",
            leaks(ip)
        );
        let a = addrs(ip);
        assert!(a.contains("ens5 UP <addr>/24 <addr>/64"), "{a:?}");
        let route = "default via 10.0.4.1 dev ens5 proto dhcp src 10.0.4.17 metric 100\n\
                     10.0.4.0/24 dev ens5 proto kernel scope link src 10.0.4.17\n";
        let r = redacted_lines(route);
        assert!(
            r.contains("default via <addr> dev ens5 proto dhcp src <addr> metric 100"),
            "{r:?}"
        );
        // an EC2 private DNS name in a mount source (nv-stx7's review of #436), bare and fully qualified
        let mounts = "/mnt/nfs 10.0.9.2:/export nfs4 rw,addr=10.0.9.2,clientaddr=10.0.4.17\n/ /dev/nvme0n1p1 ext4 rw\n\
                      /mnt/b ip-10-0-9-3.ec2.internal:/b nfs4 rw\n/mnt/c ip-10-0-9-4:/c nfs4 rw\n";
        let m = redacted_lines(mounts);
        let link = "ens5 UP 00:00:5e:00:53:01 <BROADCAST,MULTICAST,UP>\n";
        assert_eq!(leaks(link), vec!["00:00:5e:00:53:01".to_owned()]);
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
            "<addr>.ec2.internal:/b",
            "<addr>:/c",
        ] {
            assert!(all.contains(keep), "{keep} lost: {all}");
        }
        // PRESERVE: words that only contain "ip-" are not names
        for kept in ["vip-1-2-3-4", "ip-route", "ip-1-2-3"] {
            assert_eq!(redact_token(kept), kept);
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

    /// nv-stx7's review of #436: a clock that follows no source, or whose root distance takes it out of bounds,
    /// is refused even with offset ~0 and leap Normal. The bounds are worked by hand here, never by the gate's
    /// own arithmetic.
    #[test]
    fn the_clock_gate_refuses_a_local_reference_and_counts_root_distance() {
        // fields: 0 ref id, 1 name, 2 stratum, 3 ref time, 4 offset, 5..9, 10 root delay, 11 root dispersion, 13 leap
        let line = |id: &str, stratum: &str, off: &str, delay: &str, disp: &str| {
            format!(
                "{id},src,{stratum},1730592000.1,{off},0.0,0.1,1.2,0.0,0.0,{delay},{disp},64.0,Normal\n"
            )
        };
        // PRESERVE: Amazon Time Sync-like, 0.0001 + 0.0002 + 0.001/2 = 0.0008 s
        let good = clock_preflight(
            Some(&line("A9FEA97B", "4", "0.000100", "0.001", "0.0002")),
            0.25,
        );
        assert_eq!(good["ok"], true, "{good}");
        // DENY: chrony serving its own local clock (local stratum 10 is chrony's default)
        let local = clock_preflight(
            Some(&line("7F7F0101", "10", "0.000000", "0.0", "0.0")),
            0.25,
        );
        assert_eq!(local["ok"], false);
        let why = local["why"].to_string();
        assert!(
            why.contains("local clock") && why.contains("stratum 10"),
            "{why}"
        );
        // DENY: the local reference at a configured low stratum is still refused by its reference ID
        let local3 = clock_preflight(Some(&line("7f7f0101", "3", "0.000000", "0.0", "0.0")), 0.25);
        assert_eq!(local3["ok"], false);
        // DENY: an unsynchronised server (stratum 16) with a real-looking reference ID
        assert_eq!(
            clock_preflight(Some(&line("A9FEA97B", "16", "0.0", "0.0", "0.0")), 0.25)["ok"],
            false
        );
        // DENY: offset 0.10 alone is in bounds, but 0.10 + dispersion 0.12 + delay 0.08/2 = 0.26 s > 0.25 s
        let far = clock_preflight(
            Some(&line("A9FEA97B", "4", "0.100000", "0.08", "0.12")),
            0.25,
        );
        assert_eq!(far["ok"], false);
        assert!(
            far["why"][0]
                .as_str()
                .unwrap()
                .contains("worst-case error 0.26"),
            "{far}"
        );
        // PRESERVE at the edge: 0.10 + 0.10 + 0.08/2 = 0.24 s <= 0.25 s
        assert_eq!(
            clock_preflight(
                Some(&line("A9FEA97B", "4", "-0.100000", "0.08", "0.10")),
                0.25
            )["ok"],
            true
        );
        // a field that is not a number fails closed
        assert_eq!(
            clock_preflight(Some(&line("A9FEA97B", "4", "0.0", "nan", "0.0")), 0.25)["ok"],
            false
        );
    }

    /// `ntpq -c rv` on the fsp01 BF3 at 07:29:15Z, 4 November 2026 (window 20261104-dcr13), verbatim (the gate runs
    /// `ntpq -n -c rv`; `-n` only stops refid name lookups and changes no field the gate reads): ntpd
    /// unsynchronised (`minsane 3` with one reachable source). `timedatectl show -p NTPSynchronized` said
    /// `NTPSynchronized=yes` at 07:29:14Z on the same card.
    const NTPQ_RV_UNSYNCED: &str =
        "associd=0 status=c016 leap_alarm, sync_unspec, 1 event, restart,
leap=11, stratum=16, precision=-23, rootdelay=0.0, rootdisp=73.065,
refid=INIT, reftime=00000000.00000000 2036-02-07T06:28:16.000Z, tc=0, peer=0,
offset=0.0, frequency=0.0, sys_jitter=0.0, clk_jitter=0.000119,
clock=ee955d4b.edd9ad2f 2026-11-04T07:29:15.929Z, processor=\"aarch64\",
system=\"Linux/6.8.0-1030-bluefield\", version=\"ntpd ntpsec-1.2.2\",
clk_wander=0.0, leapsec=\"2017-01-01T00:00Z\", expire=\"2027-06-28T00:00Z\",
mintc=0
";

    /// The same card at 08:01:00Z, after the operator's q3 fix (fsp01 the sole server, `tos minsane 1`): synchronised,
    /// `*` system peer, yet the status word still says `sync_unspec`. Verbatim.
    const NTPQ_RV_SYNCED: &str =
        "associd=0 status=0018 leap_none, sync_unspec, 1 event, no_sys_peer,
leap=00, stratum=4, precision=-23, rootdelay=17.2, rootdisp=7.03,
refid=192.168.98.1, reftime=ee956472.a04c4914 2026-11-04T07:59:46.626Z, tc=6,
peer=17767, offset=-1.33888, frequency=-0.51712, sys_jitter=0.909149,
clk_jitter=0.417024, clock=ee9564bc.64c5973f 2026-11-04T08:01:00.393Z,
processor=\"aarch64\", system=\"Linux/6.8.0-1030-bluefield\",
version=\"ntpd ntpsec-1.2.2\", clk_wander=0.18283, tai=37,
leapsec=\"2017-01-01T00:00Z\", expire=\"2027-06-28T00:00Z\", mintc=0
";

    #[test]
    fn ntpsec_unsynced_refuses_although_timedatectl_said_synchronised() {
        let v = clock_preflight_ntpsec(Some(NTPQ_RV_UNSYNCED), 0.25);
        assert_eq!(v["ok"], false, "{v}");
        assert_eq!(v["source"], "ntpsec");
        let why = v["why"].to_string();
        for part in [
            "leap \\\"11\\\"",
            "stratum 16",
            "peer 0",
            "refid \\\"INIT\\\"",
        ] {
            assert!(why.contains(part), "{part} missing from {why}");
        }
    }

    #[test]
    fn ntpsec_synced_passes_although_the_status_word_says_sync_unspec() {
        assert!(NTPQ_RV_SYNCED.contains("sync_unspec"));
        let v = clock_preflight_ntpsec(Some(NTPQ_RV_SYNCED), 0.25);
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["stratum"], 4);
        assert_eq!(v["peer"], 17767);
        assert_eq!(v["ref_id"], "192.168.98.1");
        // worked by hand, in ms: |-1.33888| + 7.03 + 17.2 / 2 = 16.96888 ms = 0.01696888 s
        let e = v["max_error_s"].as_f64().unwrap();
        assert!((e - 0.016_968_88).abs() < 1e-9, "{e}");
        assert!(
            (v["offset_s"].as_f64().unwrap() + 0.001_338_88).abs() < 1e-12,
            "{v}"
        );
    }

    /// Each case changes one value of the synchronised capture, and each must refuse with its own reason.
    #[test]
    fn ntpsec_gate_refuses_each_unsynchronised_or_unbounded_field() {
        let with = |from: &str, to: &str| {
            assert!(NTPQ_RV_SYNCED.contains(from), "fixture lacks {from}");
            clock_preflight_ntpsec(Some(&NTPQ_RV_SYNCED.replacen(from, to, 1)), 0.25)
        };
        let cases = [
            ("leap=00,", "leap=11,", "leap \"11\""),
            ("leap=00,", "leap=01,", "leap \"01\""),
            ("stratum=4,", "stratum=16,", "stratum 16"),
            ("peer=17767,", "peer=0,", "peer 0"),
            (
                "refid=192.168.98.1,",
                "refid=INIT,",
                "names no real time source",
            ),
            (
                "refid=192.168.98.1,",
                "refid=.INIT.,",
                "names no real time source",
            ),
            (
                "refid=192.168.98.1,",
                "refid=.step.,",
                "names no real time source",
            ),
            (
                "refid=192.168.98.1,",
                "refid=127.127.1.0,",
                "names no real time source",
            ),
            (
                "refid=192.168.98.1,",
                "refid=,",
                "names no real time source",
            ),
            // 300 ms offset alone: 0.3 + 0.00703 + 0.0086 > 0.25 s
            ("offset=-1.33888,", "offset=300.0,", "worst-case error"),
            ("rootdisp=7.03,", "rootdisp=nan,", "rootdisp"),
            ("rootdelay=17.2,", "", "rootdelay"),
            ("peer=17767,", "peer=x,", "peer Some(\"x\")"),
        ];
        for (from, to, reason) in cases {
            let v = with(from, to);
            assert_eq!(v["ok"], false, "{from} -> {to}: {v}");
            let why: Vec<String> = v["why"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| w.as_str().unwrap().to_owned())
                .collect();
            assert!(
                why.iter().any(|w| w.contains(reason)),
                "{from} -> {to}: {reason} not in {why:?}"
            );
        }
        // the milliseconds really are converted: a 200 ms offset is 0.2 s, in bounds at 0.25 s only as seconds
        // (0.2 + 0.00703 + 0.0086 = 0.21563 s)
        assert_eq!(with("offset=-1.33888,", "offset=200.0,")["ok"], true);
        assert_eq!(clock_preflight_ntpsec(None, 0.25)["ok"], false);
        assert_eq!(clock_preflight_ntpsec(Some("garbage"), 0.25)["ok"], false);
        assert_eq!(clock_preflight_ntpsec(Some(""), 0.25)["ok"], false);
    }

    /// A fake tool: its name and what running it returns.
    type FakeTool<'a> = (&'a str, fn() -> Tool);

    /// A runner standing in for `run_tool`, recording every tool asked.
    fn runner<'a>(
        calls: &'a std::cell::RefCell<Vec<String>>,
        tools: &'a [FakeTool<'a>],
    ) -> impl Fn(&str, &[&str]) -> Tool + 'a {
        move |prog: &str, args: &[&str]| {
            calls
                .borrow_mut()
                .push(format!("{prog} {}", args.join(" ")));
            tools
                .iter()
                .find(|(p, _)| *p == prog)
                .map_or(Tool::Absent, |(_, f)| f())
        }
    }

    fn ran(stdout: &str) -> Tool {
        Tool::Ran {
            code: Some(0),
            stdout: stdout.to_owned(),
            stderr: String::new(),
        }
    }

    /// The XO's case (4 November 2026): timedatectl says synchronised, ntpd says not. The command must ask chronyc
    /// (absent on the card), then ntpq, never timedatectl, and refuse; with the synchronised capture it passes.
    #[test]
    fn ntpsec_unsynced_refuses_although_timedatectl_says_synced_end_to_end() {
        let timedatectl: fn() -> Tool = || ran("NTPSynchronized=yes\n");
        for (rv, ok) in [
            ((|| ran(NTPQ_RV_UNSYNCED)) as fn() -> Tool, false),
            (|| ran(NTPQ_RV_SYNCED), true),
        ] {
            let calls = std::cell::RefCell::new(Vec::new());
            let tools = [("ntpq", rv), ("timedatectl", timedatectl)];
            let v = clock_preflight_cmd(&runner(&calls, &tools), 0.25);
            assert_eq!(v["ok"], ok, "{v}");
            assert_eq!(v["source"], "ntpsec");
            assert_eq!(
                *calls.borrow(),
                vec!["chronyc -c tracking".to_owned(), "ntpq -n -c rv".to_owned()]
            );
        }
    }

    /// ntpd is asked only when chronyc is not installed; any other chronyc outcome is decided (and here refused) by
    /// the chrony gate, never by falling back to ntpq.
    #[test]
    fn ntpq_is_asked_only_when_chronyc_is_absent() {
        assert_eq!(pick_clock_source(&Tool::Absent), ClockSource::Ntpsec);
        let failing = [
            Tool::Ran {
                code: Some(1),
                stdout: String::new(),
                stderr: "506 Cannot talk to daemon".to_owned(),
            },
            Tool::Ran {
                code: None,
                stdout: String::new(),
                stderr: String::new(),
            },
            Tool::Timeout,
            Tool::SpawnError("permission denied".to_owned()),
        ];
        for t in &failing {
            assert_eq!(pick_clock_source(t), ClockSource::Chrony, "{t:?}");
        }
        let fail: fn() -> Tool = || Tool::Timeout;
        let synced: fn() -> Tool = || ran(NTPQ_RV_SYNCED);
        let calls = std::cell::RefCell::new(Vec::new());
        let tools = [("chronyc", fail), ("ntpq", synced)];
        let v = clock_preflight_cmd(&runner(&calls, &tools), 0.25);
        assert_eq!(v["ok"], false, "{v}");
        assert_eq!(v["source"], "chrony");
        assert_eq!(*calls.borrow(), vec!["chronyc -c tracking".to_owned()]);
        // chrony present and synchronised: the chrony gate decides and passes
        let chrony_ok: fn() -> Tool = || {
            ran(
                "A9FEA97B,169.254.169.123,4,1730592000.1,0.000100,0.0,0.1,1.2,0.0,0.0,0.001,0.0002,64.0,Normal\n",
            )
        };
        let calls = std::cell::RefCell::new(Vec::new());
        let tools = [("chronyc", chrony_ok), ("ntpq", synced)];
        let v = clock_preflight_cmd(&runner(&calls, &tools), 0.25);
        assert_eq!(
            (v["ok"].clone(), v["source"].clone()),
            (json!(true), json!("chrony"))
        );
        // neither installed: refused, naming both
        let calls = std::cell::RefCell::new(Vec::new());
        let v = clock_preflight_cmd(&runner(&calls, &[]), 0.25);
        assert_eq!(v["ok"], false);
        assert!(
            v["why"].to_string().contains("neither chronyc nor ntpq"),
            "{v}"
        );
    }
}
