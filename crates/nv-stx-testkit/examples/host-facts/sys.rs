//! Read-only sysfs and procfs facts under a [`Root`] prefix (`/` on a host, a temporary tree in tests).
//!
//! Serial numbers never leave this module because they are never read: no `serial`, `subsysnqn`, `wwid`, `nguid`,
//! `uuid` or `eui` file of an NVMe device, and no DMI `*_serial`, `product_uuid` or `*_asset_tag` (D35 bed plan §5;
//! committed records never contain device serials). Every reader names the exact file it opens.

use nv_stx_testkit::guard::{self, DeviceClass};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub(crate) struct Root(pub(crate) PathBuf);

impl Root {
    pub(crate) fn at(&self, abs: &str) -> PathBuf {
        self.0.join(abs.trim_start_matches('/'))
    }
    /// The file's text with surrounding whitespace removed.
    pub(crate) fn read(&self, abs: &str) -> Option<String> {
        self.read_raw(abs).map(|s| s.trim().to_owned())
    }
    /// The file's text exactly, except one trailing newline (sysfs appends it; the padding before it is kept).
    pub(crate) fn read_raw(&self, abs: &str) -> Option<String> {
        let s = fs::read_to_string(self.at(abs)).ok()?;
        Some(s.strip_suffix('\n').unwrap_or(&s).to_owned())
    }
    pub(crate) fn entries(&self, abs: &str) -> Vec<String> {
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

/// One `/proc/self/mountinfo` line: device `major:minor`, mount point, filesystem type and source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountLine {
    pub(crate) dev: String,
    pub(crate) mount_point: String,
    pub(crate) fstype: String,
    pub(crate) source: String,
}

pub(crate) fn mounts(r: &Root) -> Vec<MountLine> {
    let text = r.read_raw("/proc/self/mountinfo").unwrap_or_default();
    text.lines().filter_map(parse_mountinfo_line).collect()
}

fn parse_mountinfo_line(line: &str) -> Option<MountLine> {
    let (left, right) = line.split_once(" - ")?;
    let mut l = left.split(' ');
    let dev = l.nth(2)?.to_owned();
    let mount_point = unescape(l.nth(1)?);
    let mut rr = right.split(' ');
    Some(MountLine {
        dev,
        mount_point,
        fstype: rr.next()?.to_owned(),
        source: rr.next()?.to_owned(),
    })
}

fn unescape(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// The mount that contains `path` (the longest mount point that is a path prefix).
pub(crate) fn mount_of<'a>(ms: &'a [MountLine], path: &str) -> Option<&'a MountLine> {
    ms.iter()
        .filter(|m| {
            path == m.mount_point
                || m.mount_point == "/"
                || path.starts_with(&format!("{}/", m.mount_point))
        })
        .max_by_key(|m| m.mount_point.len())
}

/// Swap devices from `/proc/swaps` (first column, file swaps included).
pub(crate) fn swaps(r: &Root) -> Vec<String> {
    r.read_raw("/proc/swaps")
        .unwrap_or_default()
        .lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect()
}

/// One NVMe namespace block device (`/sys/block/nvme<N>n<M>`; the hidden multipath paths `nvme<N>c<C>n<M>` are not
/// devices and are skipped).
#[derive(Debug, Clone)]
pub(crate) struct Namespace {
    pub(crate) name: String,
    /// The model exactly as read (padding kept) through the namespace's own block device,
    /// `/sys/block/<ns>/device/model`. Never through `/sys/class/nvme/nvme<N>`: under native multipath the `N` of
    /// `nvme<N>n<M>` is the subsystem instance, so the same-index controller can be another device (#266's review).
    pub(crate) model_raw: Option<String>,
    pub(crate) firmware_rev: Option<String>,
    pub(crate) size_bytes: Option<u64>,
    pub(crate) write_cache: Option<String>,
    pub(crate) rotational: Option<String>,
    /// `major:minor` of the namespace, then of each partition.
    pub(crate) dev: Option<String>,
    pub(crate) partitions: Vec<(String, Option<String>)>,
    pub(crate) holders: Vec<String>,
}

impl Namespace {
    pub(crate) fn model(&self) -> Option<&str> {
        self.model_raw.as_deref().map(str::trim)
    }
    /// The namespace's own device and every partition device.
    fn devs(&self) -> impl Iterator<Item = &str> {
        self.dev
            .as_deref()
            .into_iter()
            .chain(self.partitions.iter().filter_map(|(_, d)| d.as_deref()))
    }
    fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.name.as_str()).chain(self.partitions.iter().map(|(n, _)| n.as_str()))
    }
}

pub(crate) fn namespaces(r: &Root) -> Vec<Namespace> {
    r.entries("/sys/block")
        .into_iter()
        .filter_map(|name| {
            let (_, ns) = guard::nvme_namespace(&format!("/dev/{name}"))?;
            Some(namespace(r, ns))
        })
        .collect()
}

fn namespace(r: &Root, name: String) -> Namespace {
    let base = format!("/sys/block/{name}");
    // SEAM-19 INV-DEP-60: the namespace's own device decides; an unreadable model stays None (class unknown), never a
    // fallback to the same-index controller
    let model_raw = r.read_raw(&format!("{base}/device/model"));
    let firmware_rev = r.read(&format!("{base}/device/firmware_rev"));
    let size_bytes = r
        .read(&format!("{base}/size"))
        .and_then(|s| s.parse::<u64>().ok())
        .and_then(|sectors| sectors.checked_mul(512));
    let partitions = r
        .entries(&base)
        .into_iter()
        .filter(|e| e.starts_with(&name) && e.len() > name.len())
        .map(|p| {
            let dev = r.read(&format!("{base}/{p}/dev"));
            (p, dev)
        })
        .collect::<Vec<_>>();
    let mut holders = r.entries(&format!("{base}/holders"));
    for (p, _) in &partitions {
        holders.extend(r.entries(&format!("{base}/{p}/holders")));
    }
    Namespace {
        model_raw,
        firmware_rev,
        size_bytes,
        write_cache: r.read(&format!("{base}/queue/write_cache")),
        rotational: r.read(&format!("{base}/queue/rotational")),
        dev: r.read(&format!("{base}/dev")),
        partitions,
        holders,
        name,
    }
}

/// Why a namespace is in use, if it is: the root filesystem's disk, a mounted namespace or partition, a holder
/// (device-mapper, md, a partition in use by another stack) or swap. Empty means free.
pub(crate) fn in_use(ns: &Namespace, ms: &[MountLine], swap: &[String]) -> Vec<String> {
    let mut why = Vec::new();
    let devs: Vec<&str> = ns.devs().collect();
    if let Some(root) = ms.iter().find(|m| m.mount_point == "/")
        && devs.contains(&root.dev.as_str())
    {
        why.push("root-disk".to_owned());
    }
    for m in ms.iter().filter(|m| devs.contains(&m.dev.as_str())) {
        why.push(format!("mounted:{}", m.mount_point));
    }
    if !ns.holders.is_empty() {
        why.push(format!("holders:{}", ns.holders.join(",")));
    }
    let names: Vec<&str> = ns.names().collect();
    for s in swap {
        let base = s.rsplit('/').next().unwrap_or(s);
        if names.contains(&base) {
            why.push(format!("swap:{s}"));
        }
    }
    why
}

/// The namespace (if any) that holds the filesystem of device `dev` (`major:minor`).
pub(crate) fn namespace_of_dev<'a>(nss: &'a [Namespace], dev: &str) -> Option<&'a Namespace> {
    nss.iter().find(|n| n.devs().any(|d| d == dev))
}

/// The gate's verdict for one namespace: eligible only when the shared classifier says instance store and the
/// namespace is free (`in_use` empty). The reasons name every failed condition.
pub(crate) fn eligibility(
    ns: &Namespace,
    ms: &[MountLine],
    swap: &[String],
    instance_store_models: &[String],
) -> (DeviceClass, Vec<String>) {
    // SEAM-19 INV-DEP-60: the shared fail-closed classifier first; the in-use checks only ever add refusals
    let class = guard::classify_nvme_model(ns.model(), instance_store_models);
    let mut why = Vec::new();
    if class != DeviceClass::InstanceStore {
        why.push(format!("class:{}", class.name()));
    }
    why.extend(in_use(ns, ms, swap));
    (class, why)
}

/// The mapping's `instance_store_model_strings` (SEAM-19 §3.28.4), parsed as the scenarios runner parses it: a missing
/// key, a non-array or a non-string entry is an error, never an empty list taken as fine.
pub(crate) fn instance_store_models(toml_text: &str) -> Result<Vec<String>, String> {
    let v: toml::Table = toml_text.parse().map_err(|e| format!("mapping: {e}"))?;
    v.get("instance_store_model_strings")
        .and_then(toml::Value::as_array)
        .ok_or("instance_store_model_strings is missing or not an array")?
        .iter()
        .map(|e| {
            e.as_str()
                .map(str::to_owned)
                .ok_or_else(|| "instance_store_model_strings has a non-string entry".to_owned())
        })
        .collect()
}

/// `cpufreq` policies: driver, governor and frequencies (kHz), or none on a host that does not expose cpufreq.
pub(crate) fn cpufreq(r: &Root) -> BTreeMap<String, BTreeMap<String, String>> {
    let base = "/sys/devices/system/cpu/cpufreq";
    let mut out = BTreeMap::new();
    for p in r
        .entries(base)
        .into_iter()
        .filter(|p| p.starts_with("policy"))
    {
        let mut m = BTreeMap::new();
        for f in [
            "scaling_driver",
            "scaling_governor",
            "cpuinfo_min_freq",
            "cpuinfo_max_freq",
            "scaling_cur_freq",
            "affected_cpus",
        ] {
            if let Some(v) = r.read(&format!("{base}/{p}/{f}")) {
                m.insert(f.to_owned(), v);
            }
        }
        out.insert(p, m);
    }
    out
}

/// Thermal zone name → (type, millidegrees C).
pub(crate) type Zones = BTreeMap<String, (String, Option<i64>)>;

/// Thermal zones and hwmon chip names.
pub(crate) fn thermal(r: &Root) -> (Zones, Vec<String>) {
    let mut zones = BTreeMap::new();
    for z in r
        .entries("/sys/class/thermal")
        .into_iter()
        .filter(|z| z.starts_with("thermal_zone"))
    {
        let t = r
            .read(&format!("/sys/class/thermal/{z}/type"))
            .unwrap_or_default();
        let temp = r
            .read(&format!("/sys/class/thermal/{z}/temp"))
            .and_then(|s| s.parse().ok());
        zones.insert(z, (t, temp));
    }
    let hwmon = r
        .entries("/sys/class/hwmon")
        .into_iter()
        .filter_map(|h| r.read(&format!("/sys/class/hwmon/{h}/name")))
        .collect();
    (zones, hwmon)
}

/// DMI identity fields that carry no serial: vendor, product (the EC2 instance type on Nitro), version, BIOS.
pub(crate) const DMI_FIELDS: [&str; 5] = [
    "sys_vendor",
    "product_name",
    "product_version",
    "bios_vendor",
    "bios_version",
];

pub(crate) fn dmi(r: &Root) -> BTreeMap<String, String> {
    DMI_FIELDS
        .iter()
        .filter_map(|f| {
            r.read(&format!("/sys/class/dmi/id/{f}"))
                .map(|v| ((*f).to_owned(), v))
        })
        .collect()
}

/// `metal` (a `.metal` product), `virtual` (an x86 `hypervisor` CPU flag, or an Amazon EC2 product that is not
/// `.metal`), else `unknown`. A hint for the record, never a decision.
pub(crate) fn virtualization_hint(dmi: &BTreeMap<String, String>, cpuinfo: &str) -> &'static str {
    let product = dmi.get("product_name").map(String::as_str).unwrap_or("");
    if product.ends_with(".metal") || product.contains(".metal-") {
        return "metal";
    }
    let hv_flag = cpuinfo
        .lines()
        .filter(|l| l.starts_with("flags"))
        .any(|l| l.split_whitespace().any(|w| w == "hypervisor"));
    if hv_flag || dmi.get("sys_vendor").map(String::as_str) == Some("Amazon EC2") {
        return "virtual";
    }
    "unknown"
}

/// One network interface of the node: name, ARP type and speed (Mbit/s, `-1` when unknown). Never the MAC address,
/// never an IP address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Nic {
    pub(crate) name: String,
    pub(crate) arp_type: Option<String>,
    pub(crate) speed: Option<String>,
}

/// The node's NICs (WP-M0-14 task 5, SEAM-11 §3.5 `nics`): interfaces under `/sys/class/net` with a `device` link (a
/// physical NIC or a VM's virtual PCI NIC). `lo`, bridges, `veth*`, `docker*` and other software interfaces have no
/// `device` link and are not the node's NICs.
pub(crate) fn nics(r: &Root) -> Vec<Nic> {
    r.entries("/sys/class/net")
        .into_iter()
        .filter(|n| r.at(&format!("/sys/class/net/{n}/device")).exists())
        .map(|n| Nic {
            arp_type: r.read(&format!("/sys/class/net/{n}/type")),
            speed: r.read(&format!("/sys/class/net/{n}/speed")),
            name: n,
        })
        .collect()
}

/// The CPU description: the first `model name` (x86), else the first `CPU implementer` and `CPU part` (arm64), from
/// `/proc/cpuinfo` text.
pub(crate) fn cpu_model(cpuinfo: &str) -> Option<String> {
    let first = |key: &str| {
        cpuinfo.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim() == key).then(|| v.trim().to_owned())
        })
    };
    if let Some(m) = first("model name") {
        return Some(m);
    }
    match (first("CPU implementer"), first("CPU part")) {
        (Some(i), Some(p)) => Some(format!("implementer {i} part {p}")),
        _ => None,
    }
}

/// `MemTotal` and `MemAvailable` in KiB.
pub(crate) fn meminfo(r: &Root) -> (Option<u64>, Option<u64>) {
    let text = r.read_raw("/proc/meminfo").unwrap_or_default();
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
    };
    (field("MemTotal:"), field("MemAvailable:"))
}

/// `/etc/os-release` fields that name the OS (never a machine identity).
pub(crate) fn os_release(r: &Root) -> BTreeMap<String, String> {
    let text = r.read_raw("/etc/os-release").unwrap_or_default();
    text.lines()
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| matches!(*k, "ID" | "VERSION_ID" | "PRETTY_NAME" | "VERSION_CODENAME"))
        .map(|(k, v)| (k.to_owned(), v.trim_matches('"').to_owned()))
        .collect()
}

/// Leftover processes a session must not start beside: `nv-stx-run-*`, `tikv-server`, `pd-server` (by the basename of
/// argv[0]), excluding `self_pid`.
pub(crate) fn leftovers(r: &Root, self_pid: u32) -> Vec<String> {
    let mut out = Vec::new();
    for pid in r.entries("/proc") {
        if !pid.bytes().all(|b| b.is_ascii_digit()) || pid == self_pid.to_string() {
            continue;
        }
        let Ok(cmd) = fs::read(r.at(&format!("/proc/{pid}/cmdline"))) else {
            continue;
        };
        let argv0 = cmd.split(|b| *b == 0).next().unwrap_or(&[]);
        let argv0 = String::from_utf8_lossy(argv0);
        let base = argv0.rsplit('/').next().unwrap_or(&argv0);
        if base.starts_with("nv-stx-run-") || base == "tikv-server" || base == "pd-server" {
            out.push(format!("{pid}:{base}"));
        }
    }
    out
}

/// Parsed `chronyc -c tracking`: stratum, system-time offset (s) and leap status. The reference ID and name are not
/// kept.
pub(crate) fn parse_chrony_tracking(csv: &str) -> Option<(String, String, String)> {
    let f: Vec<&str> = csv.trim().split(',').collect();
    Some((
        (*f.get(2)?).to_owned(),
        (*f.get(4)?).to_owned(),
        (*f.get(13)?).to_owned(),
    ))
}

/// `devlink -j dev show` stdout: the device handles, or `None` if the output is not that shape.
pub(crate) fn devlink_devices(json: &str) -> Option<Vec<String>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let dev = v.get("dev")?.as_object()?;
    Some(dev.keys().cloned().collect())
}

/// A temporary fake root for tests.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod testtree {
    use super::Root;
    use std::fs;
    use std::path::PathBuf;

    pub(crate) fn tree() -> (Root, PathBuf) {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("host-facts-sys-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        (Root(d.clone()), d)
    }

    pub(crate) fn put(r: &Root, abs: &str, text: &str) {
        let p = r.at(abs);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::testtree::{put, tree};
    use super::*;

    #[test]
    fn mountinfo_lines_parse_and_the_longest_prefix_wins() {
        let (r, d) = tree();
        put(
            &r,
            "/proc/self/mountinfo",
            "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/root rw\n\
             30 22 259:4 / /mnt/pool\\040x rw - xfs /dev/nvme1n1 rw\n",
        );
        let ms = mounts(&r);
        assert_eq!(ms.len(), 2);
        assert_eq!(ms[1].mount_point, "/mnt/pool x");
        assert_eq!(mount_of(&ms, "/mnt/pool x/a").unwrap().dev, "259:4");
        assert_eq!(mount_of(&ms, "/var/lib").unwrap().dev, "259:2");
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn chrony_and_devlink_shapes() {
        let line = "A9FEA97B,169.254.169.123,3,1730000000.1,-0.000012345,0.0,0.0,1.0,0.0,0.0,0.0,0.0,16.0,Normal";
        assert_eq!(
            parse_chrony_tracking(line),
            Some(("3".into(), "-0.000012345".into(), "Normal".into()))
        );
        assert_eq!(devlink_devices(r#"{"dev":{}}"#), Some(vec![]));
        assert_eq!(
            devlink_devices(r#"{"dev":{"pci/0000:03:00.0":{}}}"#),
            Some(vec!["pci/0000:03:00.0".to_owned()])
        );
        assert_eq!(devlink_devices("not json"), None);
    }

    #[test]
    fn mapping_parse_fails_closed() {
        assert_eq!(
            instance_store_models("instance_store_model_strings = [\"A\", \"B\"]").unwrap(),
            vec!["A".to_owned(), "B".to_owned()]
        );
        assert_eq!(
            instance_store_models("instance_store_model_strings = []").unwrap(),
            Vec::<String>::new()
        );
        assert!(instance_store_models("").is_err());
        assert!(instance_store_models("instance_store_model_strings = \"A\"").is_err());
        assert!(instance_store_models("instance_store_model_strings = [1]").is_err());
        assert!(instance_store_models("not toml [").is_err());
    }

    #[test]
    fn virtualization_hints() {
        let mut d = BTreeMap::new();
        d.insert("sys_vendor".into(), "Amazon EC2".into());
        d.insert("product_name".into(), "i4i.2xlarge".into());
        assert_eq!(virtualization_hint(&d, ""), "virtual");
        d.insert("product_name".into(), "i4i.metal".into());
        assert_eq!(virtualization_hint(&d, "flags : fpu hypervisor"), "metal");
        let mut w = BTreeMap::new();
        w.insert("sys_vendor".into(), "ASUS".into());
        assert_eq!(virtualization_hint(&w, "flags : fpu sse2"), "unknown");
        assert_eq!(virtualization_hint(&w, "flags : fpu hypervisor"), "virtual");
    }
}
