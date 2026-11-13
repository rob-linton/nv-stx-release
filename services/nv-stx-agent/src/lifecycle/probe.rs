//! The startup probes that fill one [`ProbeSnapshot`] (SEAM-19 §3.27 "Probe sources", 0.29; WP-D0-04 task 2).
//!
//! Std-only reads of world-readable files under a root (production `/`): no exec, no root, no vendor SDK or tool
//! (INV-DEP-43), nothing a `PrivateDevices=yes`, `ProtectSystem=strict` unit cannot read. Every read is bounded. Each
//! probe yields `Result<String, ProbeError>`; [`snapshot`] runs them all and refuses with every fact that has no value
//! named at once (one exit 78), never stopping at the first and never inventing a default, so no fact reaches
//! `PlatformFacts` as an empty string (an empty fact would pass every artifact target at verification step 5).
//!
//! Sources (nv-stx's rulings Q4 and P3.5, 4 November 2026). The preflight is exact string equality
//! (`nv_stx_config::bom::preflight`), so each produces the form the fsp01 BOM records:
//! - kernel: `/proc/sys/kernel/osrelease`, unchanged (`6.8.0-1030-bluefield`, the BOM's `os.kernel`), also
//!   `PlatformFacts.kernel`;
//! - glibc: the one `release version <X.Y>` string inside the `libc.so.6` that `/proc/self/maps` names as executable,
//!   read up to a hard cap (`2.39`);
//! - systemd: `N` of the one `libsystemd-shared-<N>.so` in `/usr/lib/<multiarch>/systemd/` (`255`) or
//!   `/usr/lib/systemd/` (Ubuntu 22.04: `249`): the installed version, as `systemctl --version` (the BOM's source)
//!   reports it, not PID 1's;
//! - on a `generic-host` build only (SEAM-19 OD-DEP-32 (a)): the EC2 instance type from the DMI `product_name` when
//!   `sys_vendor` is `Amazon EC2` (else none), and the one CPU `model name` in `/proc/cpuinfo` (else none); the card
//!   facts below are not probed there (a generic host has none, §3.28.1);
//! - cgroup mode: the `/proc/mounts` entry mounted exactly at `/sys/fs/cgroup`; `cgroup2` is `stat -fc %T`'s
//!   `cgroup2fs` (the BOM's source), any other type passes through verbatim and so mismatches (69);
//! - os: `<ID>-<VERSION_ID>` from os-release, valid under the manifest `target.os` grammar
//!   (`nv_stx_package::manifest::valid_target_os`); not a preflight dimension, it feeds `PlatformFacts.os`;
//! - triple: the compile-time architecture; deployment profile: the build's `generic` feature;
//! - `cpu_features`: the `flags` (x86_64) or `Features` (aarch64) line of `/proc/cpuinfo`, the flags every processor
//!   reports, mapped to the manifest's feature names by the table beside [`normalise_cpu_features`]; an unlisted flag
//!   is ignored, and no cpuinfo is no features;
//! - the card facts (EX-D0-02, the XO's ruling of 6 November 2026: the card's own interfaces, unprivileged, plain
//!   files only, below the root), each in the fsp01 BOM's exact form or not at all:
//!   - PSID: `board_id` of every `/sys/class/infiniband/mlx5_*` function (`MT_0000000884`);
//!   - firmware: `fw_ver` of every such function (`32.50.1002`);
//!   - generation: `hca_type` of every such function through [`GENERATIONS`] (`MT41692` is `bf3`), cross-checked
//!     with the DMI `product_name`'s first word (`BlueField-3`);
//!   - BSP: the DMI `bios_version` (`4.16.0.14075`);
//!   - execution mode: `dpu` when some `/sys/class/net/*/phys_port_name` is a host-PF representor `c<N>pf<M>`
//!     (this Arm is the eswitch manager of a host), else absent, never `nic` by default;
//!   - part number: the DMI `product_sku` (`900-9D3B6-00CV-AA0`; the XO's ruling (b) of 7 November 2026: the
//!     unprivileged DMI form is the compared one, mlxconfig's VPD form `900-9D3B6-00CV-A_Ax` is never read or
//!     derived), one value of at most [`MAX_FACT`] printable-ASCII bytes;
//!   - DOCA: the content of the DOCA install's root-owned 0644 `/opt/mellanox/doca/VERSION` (`3.5.0098`), at most
//!     [`MAX_FACT`] bytes and exactly `<digits>(.<digits>)+`, else unreadable, never normalised (the dpkg
//!     `doca-runtime` version `1-3.5.0098-1.26.07…` is not read);
//!
//!   both trimmed of one trailing newline only, an empty value unreadable, a missing file absent.
//!
//!   The functions must agree: a disagreement is [`ProbeError::Unreadable`], never "first wins". In a build with the
//!   sealed test feature `bed-probe-root` the injected prober reads all seven from a fixture file below its root
//!   instead ([`PlatformProber::bed_probe_root`], SEAM-01 §3.5), and that file wins there only.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use nv_stx_package::manifest::valid_target_os;
use nv_stx_package::{DeploymentProfile, TargetTriple};

use super::facts::ProbeSnapshot;

/// Why one probe has no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeError {
    /// The source does not exist (or, for the card facts, no source is ruled).
    Absent,
    /// The source exists but cannot be read, is over its bound, or does not hold a value of the expected form.
    Unreadable,
    /// The source holds more than one candidate value; none is picked.
    Ambiguous,
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Absent => "absent",
            Self::Unreadable => "unreadable",
            Self::Ambiguous => "ambiguous",
        })
    }
}

/// The required facts that have no value, all of them, in probe order (one exit 78).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MissingFacts {
    /// `(fact, why)`; the fact is its BOM record path where it has one.
    pub(crate) facts: Vec<(&'static str, ProbeError)>,
}

impl fmt::Display for MissingFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("required platform facts are unknowable (no default is assumed):")?;
        for (name, why) in &self.facts {
            write!(f, " {name} ({why});")?;
        }
        Ok(())
    }
}

impl std::error::Error for MissingFacts {}

/// Bounds of the probed files.
const MAX_SMALL: u64 = 4 << 10;
const MAX_TABLE: u64 = 4 << 20;
const MAX_LIBC: u64 = 16 << 20;
/// The most entries a sysfs class directory (`/sys/class/infiniband`, `/sys/class/net`) may hold; more is unreadable.
const MAX_CLASS_ENTRIES: usize = 1024;
/// The longest part number or DOCA release, in bytes (after one trailing newline is removed); longer is unreadable.
const MAX_FACT: usize = 64;
/// The DOCA install's release file (root-owned 0644 on fsp01, content `3.5.0098`).
const DOCA_VERSION_FILE: &str = "/opt/mellanox/doca/VERSION";

/// `hca_type` → (the DMI `product_name`'s first word, the BOM `card.generation`). The device ID is NVIDIA's: "`bf-dev`
/// is 41686 for BlueField-2 or 41692 for BlueField-3" (BSP 4.16.0 "Updating Platform Firmware",
/// `vendor/nvidia/docs/networking-docs.nvidia.com/bsp/4.16.0/updating-platform-firmware.md` L76); the generation code
/// is the BOM's (`bf3`, `nv_stx_config::bom::Dimension::CardGeneration`). An `hca_type` not listed is unreadable,
/// never mapped by guess.
const GENERATIONS: &[(&str, &str, &str)] = &[("MT41692", "BlueField-3", "bf3")];

/// The test-only card-facts file below an injected root (SEAM-19 §3.27, `bed-probe-root` scope).
#[cfg(feature = "bed-probe-root")]
const CARD_FACTS_FILE: &str = "/nv-stx-test/card-facts";
/// Its keys, exactly: an unknown key is a malformed file.
#[cfg(feature = "bed-probe-root")]
const CARD_FACT_KEYS: [&str; 7] = [
    "part_number",
    "psid",
    "generation",
    "execution_mode",
    "firmware",
    "bsp",
    "doca",
];

/// Reads the platform under a root directory.
#[derive(Debug, Clone)]
pub(crate) struct PlatformProber {
    root: PathBuf,
    /// Set only by [`Self::bed_probe_root`] (the sealed test feature): the card facts then come from the fixture file
    /// below the root, in a build with `bed-probe-root` only. Production never sets it.
    injected: bool,
}

impl PlatformProber {
    /// SEAM-01 INV-WS-40 (0.58, `[mint.dev-only]` `nv-stx-agent/bed-probe-root`): the prober under an injected root,
    /// which also reads the test-only card-facts file there (in a build with the feature). Compiled only for tests and
    /// for that sealed feature, which `xtask dist` refuses and a release build refuses (`main.rs`).
    #[cfg(any(test, feature = "bed-probe-root"))]
    pub(crate) fn bed_probe_root(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            injected: true,
        }
    }

    /// The production prober: root `/`, no injection.
    pub(crate) fn production() -> Self {
        Self {
            root: PathBuf::from("/"),
            injected: false,
        }
    }

    /// TEST-ONLY: the same root as [`Self::bed_probe_root`] without the injection bit, the DENY half of the card-facts
    /// pair (the two differ in that one bit only). In a `bed-probe-root` build it is also `--probe-facts --probe-root`'s
    /// prober: the production sources below a fixture root, never the card-facts file.
    #[cfg(any(test, feature = "bed-probe-root"))]
    pub(crate) fn uninjected_for_test(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            injected: false,
        }
    }

    /// `abs` (an absolute path of the probed system) under the root; `None` for a path with `..` or not absolute.
    fn at(&self, abs: &str) -> Option<PathBuf> {
        let mut comps = Path::new(abs).components();
        if comps.next() != Some(Component::RootDir) {
            return None;
        }
        let mut out = self.root.clone();
        for c in comps {
            match c {
                Component::Normal(s) => out.push(s),
                Component::CurDir => {}
                Component::RootDir | Component::ParentDir | Component::Prefix(_) => return None,
            }
        }
        Some(out)
    }

    /// `abs` under the root, ready to open. Under any root other than `/` (the bed's probe root, and the DENY tests'
    /// fixture root), the path is resolved through its symlinks and must stay inside the resolved root, so a fixture
    /// symlink never reads outside it (B2 "only below the probe root"; /check-security L1). Production's root is `/`,
    /// where every path is inside it and the system's own symlinks (`/lib`, `/proc/self`) are followed as they are.
    fn resolve(&self, abs: &str) -> Result<PathBuf, ProbeError> {
        let p = self.at(abs).ok_or(ProbeError::Unreadable)?;
        if self.root == Path::new("/") {
            return Ok(p);
        }
        let real = std::fs::canonicalize(&p).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => ProbeError::Absent,
            _ => ProbeError::Unreadable,
        })?;
        let root = std::fs::canonicalize(&self.root).map_err(|_| ProbeError::Unreadable)?;
        if real.starts_with(&root) {
            Ok(real)
        } else {
            Err(ProbeError::Unreadable)
        }
    }

    fn read(&self, abs: &str, max: u64) -> Result<Vec<u8>, ProbeError> {
        read_bounded(&self.resolve(abs)?, max)
    }

    fn read_text(&self, abs: &str, max: u64) -> Result<String, ProbeError> {
        String::from_utf8(self.read(abs, max)?).map_err(|_| ProbeError::Unreadable)
    }

    /// The kernel release (`/proc/sys/kernel/osrelease`), unchanged.
    pub(crate) fn kernel(&self) -> Result<String, ProbeError> {
        let t = self.read_text("/proc/sys/kernel/osrelease", MAX_SMALL)?;
        one_token(t.strip_suffix('\n').unwrap_or(&t))
    }

    /// `<ID>-<VERSION_ID>` from `/etc/os-release` (else `/usr/lib/os-release`), unquoted per os-release(5).
    pub(crate) fn os(&self) -> Result<String, ProbeError> {
        let t = match self.read_text("/etc/os-release", MAX_SMALL) {
            Err(ProbeError::Absent) => self.read_text("/usr/lib/os-release", MAX_SMALL)?,
            other => other?,
        };
        let id = os_release_value(&t, "ID")?;
        let version = os_release_value(&t, "VERSION_ID")?;
        let s = format!("{id}-{version}");
        // the one validator of the manifest `target.os` form; a value outside it is refused, never normalised
        if valid_target_os(&s) {
            Ok(s)
        } else {
            Err(ProbeError::Unreadable)
        }
    }

    /// The cgroup mode, as `stat -fc %T /sys/fs/cgroup` names it, from `/proc/mounts`.
    pub(crate) fn cgroup_mode(&self) -> Result<String, ProbeError> {
        let t = self.read_text("/proc/mounts", MAX_TABLE)?;
        let types: BTreeSet<&str> = t
            .lines()
            .filter_map(|l| {
                let mut f = l.split_whitespace();
                let (_dev, point, fstype) = (f.next()?, f.next()?, f.next()?);
                (point == "/sys/fs/cgroup").then_some(fstype)
            })
            .collect();
        let fstype = single(types)?;
        // `stat -fc %T` names the cgroup v2 filesystem `cgroup2fs`; any other type passes through as it is and so
        // mismatches the BOM (exit 69), never guessed into a name
        Ok(if fstype == "cgroup2" {
            "cgroup2fs".to_owned()
        } else {
            one_token(fstype)?
        })
    }

    /// The glibc release of the `libc.so.6` this process has mapped executable (`/proc/self/maps`).
    pub(crate) fn glibc(&self) -> Result<String, ProbeError> {
        let maps = self.read_text("/proc/self/maps", MAX_TABLE)?;
        let paths: BTreeSet<&str> = maps
            .lines()
            .filter_map(|l| {
                let mut f = l.split_whitespace();
                let perms = f.nth(1)?;
                let path = f.nth(3)?;
                perms.contains('x').then_some(path)
            })
            .filter(|p| {
                p.starts_with('/') && Path::new(p).file_name() == Some("libc.so.6".as_ref())
            })
            .collect();
        let path = single(paths)?;
        let bytes = self.read(path, MAX_LIBC).map_err(|e| match e {
            // the library the maps name must exist: its absence is not "no glibc"
            ProbeError::Absent => ProbeError::Unreadable,
            other => other,
        })?;
        single(release_versions(&bytes)).map_err(|e| match e {
            ProbeError::Absent => ProbeError::Unreadable,
            other => other,
        })
    }

    /// The installed systemd version from `libsystemd-shared-N.so` under `/usr/lib/<multiarch>/systemd/` (Ubuntu
    /// 24.04) or `/usr/lib/systemd/` (Ubuntu 22.04, the b1 bed host): the installed package's version, as the BOM's
    /// `systemctl --version` oracle reports it, not PID 1's. Both directories are read; one version across them.
    pub(crate) fn systemd(&self) -> Result<String, ProbeError> {
        let mut versions = BTreeSet::new();
        let mut any_dir = false;
        for abs in [
            format!("/usr/lib/{}-linux-gnu/systemd", std::env::consts::ARCH),
            "/usr/lib/systemd".to_owned(),
        ] {
            let dir = match self.resolve(&abs) {
                Err(ProbeError::Absent) => continue,
                other => other?,
            };
            let entries = match std::fs::read_dir(&dir) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                other => other.map_err(|_| ProbeError::Unreadable)?,
            };
            any_dir = true;
            for entry in entries {
                let name = entry.map_err(|_| ProbeError::Unreadable)?.file_name();
                let Some(name) = name.to_str() else { continue };
                if let Some(n) = name
                    .strip_prefix("libsystemd-shared-")
                    .and_then(|r| r.strip_suffix(".so"))
                    .filter(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
                {
                    versions.insert(n.to_owned());
                }
            }
        }
        if !any_dir {
            return Err(ProbeError::Absent);
        }
        single(versions)
    }

    /// The EC2 instance type (SEAM-19 OD-DEP-32 (a), `HostMatch.instance_type`): the DMI `product_name`, read only
    /// when the DMI `sys_vendor` is `Amazon EC2` (elsewhere `product_name` is a server model, never an instance type).
    /// No DMI, or another vendor, is `Ok(None)`: this host has no instance type.
    pub(crate) fn instance_type(&self) -> Result<Option<String>, ProbeError> {
        let vendor = match self.read_text("/sys/devices/virtual/dmi/id/sys_vendor", MAX_SMALL) {
            Err(ProbeError::Absent) => return Ok(None),
            other => other?,
        };
        if vendor.trim_end_matches('\n') != "Amazon EC2" {
            return Ok(None);
        }
        let t = self
            .read_text("/sys/devices/virtual/dmi/id/product_name", MAX_SMALL)
            .map_err(|e| match e {
                // an EC2 vendor without a product name is not "no instance type"
                ProbeError::Absent => ProbeError::Unreadable,
                other => other,
            })?;
        one_token(t.strip_suffix('\n').unwrap_or(&t)).map(Some)
    }

    /// The CPU model name (`HostMatch.cpu_model`): the one distinct `model name` value in `/proc/cpuinfo`, trimmed.
    /// None reported (Arm cores print no `model name`) is `Ok(None)`; two distinct models are ambiguous.
    pub(crate) fn cpu_model(&self) -> Result<Option<String>, ProbeError> {
        let t = self.read_text("/proc/cpuinfo", MAX_TABLE)?;
        let models: BTreeSet<&str> = t
            .lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                (k.trim_end() == "model name").then_some(v.trim())
            })
            .collect();
        match single(models) {
            Err(ProbeError::Absent) => Ok(None),
            Err(e) => Err(e),
            Ok(m) if !m.is_empty() && m.bytes().all(|c| c == b' ' || c.is_ascii_graphic()) => {
                Ok(Some(m.to_owned()))
            }
            Ok(_) => Err(ProbeError::Unreadable),
        }
    }

    /// The CPU features (`PlatformFacts.cpu_features`): this build's architecture's flags line of `/proc/cpuinfo`,
    /// normalised by [`normalise_cpu_features`]. No cpuinfo is no features (an artifact naming any is then refused
    /// at step 5), never a guessed list; an unreadable or oversized one is a missing fact.
    pub(crate) fn cpu_features(&self) -> Result<Vec<String>, ProbeError> {
        let Some(arch) = CpuArch::of_build() else {
            return Ok(Vec::new());
        };
        match self.read_text("/proc/cpuinfo", MAX_TABLE) {
            Ok(t) => Ok(normalise_cpu_features(&t, arch)),
            Err(ProbeError::Absent) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    /// The installed memory in bytes (owner ruling G2-R3, the inventory report's `host.memory_bytes`): the one
    /// `MemTotal:` line of `/proc/meminfo`, `<decimal> kB`, times 1024 with an overflow check. No file is absent; no
    /// such line, two of them, another unit, a value that is not a decimal, zero, or one whose bytes overflow `u64` is
    /// unreadable, never a default. Read once at startup, beside the snapshot (SEAM-11 INV-TOP-43).
    pub(crate) fn mem_total_bytes(&self) -> Result<u64, ProbeError> {
        let t = self.read_text("/proc/meminfo", MAX_TABLE)?;
        let values: Vec<&str> = t
            .lines()
            .filter_map(|l| l.strip_prefix("MemTotal:"))
            .collect();
        let v = single(values).map_err(|_| ProbeError::Unreadable)?;
        let mut words = v.split_ascii_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some(n), Some("kB"), None)
                if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) =>
            {
                n.parse::<u64>()
                    .ok()
                    .filter(|k| *k > 0)
                    .and_then(|k| k.checked_mul(1024))
                    .ok_or(ProbeError::Unreadable)
            }
            _ => Err(ProbeError::Unreadable),
        }
    }

    /// The online CPUs (SEAM-19 §3.8 rule 3, the fit check of a budgeted preset): `/sys/devices/system/cpu/online`,
    /// one `a-b,c` list (`nv_stx_config::placement::parse_cpu_list`) with at most one trailing newline. No file is
    /// absent; anything else that is not such a list is unreadable, never a default. Read once at startup, and only
    /// for a budgeted preset.
    pub(crate) fn online_cpus(&self) -> Result<Vec<usize>, ProbeError> {
        let t = self.read_text("/sys/devices/system/cpu/online", MAX_SMALL)?;
        let list = t.strip_suffix('\n').unwrap_or(&t);
        nv_stx_config::placement::parse_cpu_list(list).map_err(|_| ProbeError::Unreadable)
    }

    /// The network interface names (owner ruling G2-R3, the inventory report's `nics`): the entries of
    /// `/sys/class/net`, sorted, through [`Self::class_entries`] (the same bound and symlink policy). More than the
    /// report's `MAX_NICS`, or a name the report refuses (a control character, whitespace or `=`), is unreadable: the
    /// whole fact, never a silently shortened list. No directory or no entry is absent. Read once at startup.
    pub(crate) fn nic_names(&self) -> Result<Vec<String>, ProbeError> {
        let names = self.class_entries("/sys/class/net", "")?;
        // SEAM-11 INV-TOP-43: a bounded read of names only; nothing is opened under an interface
        if names.len() > nv_stx_topology::report::MAX_NICS
            || names.iter().any(|n| {
                n.chars()
                    .any(|c| c.is_control() || c.is_whitespace() || c == '=')
            })
        {
            return Err(ProbeError::Unreadable);
        }
        Ok(names.into_iter().collect())
    }

    /// The Rust target triple of this build (a closed list, `TargetTriple`).
    pub(crate) fn triple(&self) -> Result<String, ProbeError> {
        let t = format!("{}-unknown-linux-gnu", std::env::consts::ARCH);
        TargetTriple::parse(&t)
            .map(|_| t)
            .ok_or(ProbeError::Unreadable)
    }

    /// One card fact from the card's own sysfs and DOCA files below the root (module doc, "the card facts"). In a
    /// build with the sealed `bed-probe-root` feature the injected prober reads it from the test-only card-facts file
    /// below its root instead, and that file wins there only.
    pub(crate) fn card(&self, key: &'static str) -> Result<String, ProbeError> {
        #[cfg(feature = "bed-probe-root")]
        if self.injected {
            return self.test_card_fact(key);
        }
        let _ = self.injected;
        match key {
            "psid" => self.ib_attr("board_id"),
            "firmware" => self.ib_attr("fw_ver"),
            "generation" => self.generation(),
            "execution_mode" => self.execution_mode(),
            "bsp" => self.dmi("bios_version"),
            "part_number" => self.part_number(),
            "doca" => self.doca_release(),
            _ => Err(ProbeError::Absent),
        }
    }

    /// The part number: the DMI `product_sku`, as it is (module doc). Never mlxconfig's VPD form, never derived.
    fn part_number(&self) -> Result<String, ProbeError> {
        let t = self.read_text("/sys/devices/virtual/dmi/id/product_sku", MAX_SMALL)?;
        bounded_fact(&t)
    }

    /// The DOCA release: the content of [`DOCA_VERSION_FILE`], exactly `<digits>(.<digits>)+`.
    fn doca_release(&self) -> Result<String, ProbeError> {
        let v = bounded_fact(&self.read_text(DOCA_VERSION_FILE, MAX_SMALL)?)?;
        // SEAM-19 INV-DEP-12: a release outside the dotted-digits form (`3.5.0098-1`, `v3.5`) is unreadable, never
        // cut or normalised into one, so the BOM's exact-string preflight never matches a value the file does not hold
        if is_dotted_release(&v) {
            Ok(v)
        } else {
            Err(ProbeError::Unreadable)
        }
    }

    /// The names in the sysfs class directory `abs` (starting with `prefix`), sorted. No directory, or no matching
    /// name, is absent; more than [`MAX_CLASS_ENTRIES`] entries is unreadable. The directory is opened through
    /// [`Self::resolve`], the same symlink policy as every other read.
    fn class_entries(&self, abs: &str, prefix: &str) -> Result<BTreeSet<String>, ProbeError> {
        let dir = self.resolve(abs)?;
        let entries = std::fs::read_dir(&dir).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => ProbeError::Absent,
            _ => ProbeError::Unreadable,
        })?;
        let mut names = BTreeSet::new();
        for (i, entry) in entries.enumerate() {
            if i >= MAX_CLASS_ENTRIES {
                return Err(ProbeError::Unreadable);
            }
            let name = entry.map_err(|_| ProbeError::Unreadable)?.file_name();
            // a name that is not UTF-8 is no device of ours (`mlx5_*`, a netdev name)
            if let Some(name) = name.to_str().filter(|n| n.starts_with(prefix)) {
                names.insert(name.to_owned());
            }
        }
        if names.is_empty() {
            return Err(ProbeError::Absent);
        }
        Ok(names)
    }

    /// The one value of the sysfs attribute `attr` that every `/sys/class/infiniband/mlx5_*` function reports. No such
    /// function is absent; a function without the attribute, or two functions that disagree, is unreadable.
    fn ib_attr(&self, attr: &str) -> Result<String, ProbeError> {
        let mut values = BTreeSet::new();
        for dev in self.class_entries("/sys/class/infiniband", "mlx5_")? {
            let t = self
                .read_text(&format!("/sys/class/infiniband/{dev}/{attr}"), MAX_SMALL)
                .map_err(|e| match e {
                    // a function that does not report the attribute cannot be said to agree
                    ProbeError::Absent => ProbeError::Unreadable,
                    other => other,
                })?;
            values.insert(one_token(t.strip_suffix('\n').unwrap_or(&t))?);
        }
        // SEAM-19 INV-DEP-12: the card's functions must agree; two values are unreadable, never "first wins", so a
        // target or BOM check never passes on one function's value while another reports a different one
        single(values).map_err(|e| match e {
            ProbeError::Ambiguous => ProbeError::Unreadable,
            other => other,
        })
    }

    /// The DMI attribute `attr` (`/sys/devices/virtual/dmi/id/`, the target of `/sys/class/dmi/id`), one token.
    fn dmi(&self, attr: &str) -> Result<String, ProbeError> {
        let t = self.read_text(&format!("/sys/devices/virtual/dmi/id/{attr}"), MAX_SMALL)?;
        one_token(t.strip_suffix('\n').unwrap_or(&t))
    }

    /// The card generation: the agreed `hca_type` through [`GENERATIONS`], cross-checked with the DMI `product_name`.
    fn generation(&self) -> Result<String, ProbeError> {
        let hca = self.ib_attr("hca_type")?;
        let &(_, dmi_word, code) = GENERATIONS
            .iter()
            .find(|(h, _, _)| *h == hca)
            .ok_or(ProbeError::Unreadable)?;
        let t = self.read_text("/sys/devices/virtual/dmi/id/product_name", MAX_SMALL)?;
        // SEAM-19 INV-DEP-12: the device ID and DMI must name the same generation; a disagreement is unreadable,
        // never one source preferred over the other
        if t.split_ascii_whitespace().next() != Some(dmi_word) {
            return Err(ProbeError::Unreadable);
        }
        Ok(code.to_owned())
    }

    /// `dpu` when some `/sys/class/net/*/phys_port_name` is a host-PF representor (`c<N>pf<M>`): this Arm is the
    /// eswitch manager of a host, which is DPU mode. None is absent, never another mode by default. A netdev whose
    /// port name cannot be read (the kernel refuses `phys_port_name` with EOPNOTSUPP on a netdev that has none) counts
    /// as no representor: that can only make the fact absent, never give it a value.
    fn execution_mode(&self) -> Result<String, ProbeError> {
        let representor = self.class_entries("/sys/class/net", "")?.iter().any(|dev| {
            self.read_text(&format!("/sys/class/net/{dev}/phys_port_name"), MAX_SMALL)
                .is_ok_and(|t| is_host_pf_port_name(t.strip_suffix('\n').unwrap_or(&t)))
        });
        if representor {
            Ok("dpu".to_owned())
        } else {
            // SEAM-19 INV-DEP-12: no host-PF representor is no execution mode, never `nic` or any other default
            Err(ProbeError::Absent)
        }
    }

    /// The DOCA release; `none` in the test fixture means "no DOCA" (explicitly, never by absence).
    fn doca(&self) -> Result<Option<String>, ProbeError> {
        let v = self.card("doca")?;
        Ok((v != "none").then_some(v))
    }

    /// TEST-ONLY (feature `bed-probe-root`, SEAM-19 §3.27): one value of `<root>/nv-stx-test/card-facts`. The file is
    /// `key=value` lines with exactly the seven keys; an unknown key or a malformed line is unreadable, a key given
    /// twice (even with the same value) is ambiguous, a key not given is absent.
    #[cfg(feature = "bed-probe-root")]
    fn test_card_fact(&self, key: &str) -> Result<String, ProbeError> {
        let t = self.read_text(CARD_FACTS_FILE, MAX_SMALL)?;
        let mut values: Vec<&str> = Vec::new();
        for line in t.lines() {
            let (k, v) = line.split_once('=').ok_or(ProbeError::Unreadable)?;
            if !CARD_FACT_KEYS.contains(&k) {
                return Err(ProbeError::Unreadable);
            }
            if k == key {
                values.push(v);
            }
        }
        match values.as_slice() {
            [] => Err(ProbeError::Absent),
            [v] => one_token(v),
            _ => Err(ProbeError::Ambiguous),
        }
    }
}

/// The architecture whose `/proc/cpuinfo` flags line is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CpuArch {
    /// x86_64: the `flags` line.
    X86_64,
    /// aarch64: the `Features` line (the kernel's hwcap names).
    Aarch64,
}

impl CpuArch {
    /// This build's architecture; none outside the closed triple list.
    fn of_build() -> Option<Self> {
        match std::env::consts::ARCH {
            "x86_64" => Some(Self::X86_64),
            "aarch64" => Some(Self::Aarch64),
            _ => None,
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::X86_64 => "flags",
            Self::Aarch64 => "Features",
        }
    }

    fn table(self) -> &'static [(&'static [&'static str], &'static str)] {
        match self {
            Self::X86_64 => X86_64_FEATURES,
            Self::Aarch64 => AARCH64_FEATURES,
        }
    }
}

/// x86_64 kernel flags → manifest `target.cpu_features` names. The manifest names are the Rust target-feature names
/// the SEAM-19 artifact fixtures use (`sse4.2`, `avx2`, `aes`); a name is given only when every listed flag is set.
/// A flag not in the table is ignored, never mapped by guess.
const X86_64_FEATURES: &[(&[&str], &str)] = &[
    (&["adx"], "adx"),
    (&["aes"], "aes"),
    (&["avx"], "avx"),
    (&["avx2"], "avx2"),
    (&["avx512_bf16"], "avx512bf16"),
    (&["avx512_bitalg"], "avx512bitalg"),
    (&["avx512bw"], "avx512bw"),
    (&["avx512cd"], "avx512cd"),
    (&["avx512dq"], "avx512dq"),
    (&["avx512f"], "avx512f"),
    (&["avx512_fp16"], "avx512fp16"),
    (&["avx512ifma"], "avx512ifma"),
    (&["avx512vbmi"], "avx512vbmi"),
    (&["avx512_vbmi2"], "avx512vbmi2"),
    (&["avx512vl"], "avx512vl"),
    (&["avx512_vnni"], "avx512vnni"),
    (&["avx512_vpopcntdq"], "avx512vpopcntdq"),
    (&["avx_vnni"], "avxvnni"),
    (&["bmi1"], "bmi1"),
    (&["bmi2"], "bmi2"),
    (&["cx16"], "cmpxchg16b"),
    (&["f16c"], "f16c"),
    (&["fma"], "fma"),
    (&["fxsr"], "fxsr"),
    (&["gfni"], "gfni"),
    (&["movbe"], "movbe"),
    (&["pclmulqdq"], "pclmulqdq"),
    (&["pni"], "sse3"),
    (&["popcnt"], "popcnt"),
    (&["rdrand"], "rdrand"),
    (&["rdseed"], "rdseed"),
    (&["sha_ni"], "sha"),
    (&["sse"], "sse"),
    (&["sse2"], "sse2"),
    (&["sse4_1"], "sse4.1"),
    (&["sse4_2"], "sse4.2"),
    (&["sse4a"], "sse4a"),
    (&["ssse3"], "ssse3"),
    (&["vaes"], "vaes"),
    (&["vpclmulqdq"], "vpclmulqdq"),
    (&["xsave"], "xsave"),
    (&["xsavec"], "xsavec"),
    (&["xsaveopt"], "xsaveopt"),
    (&["xsaves"], "xsaves"),
];

/// aarch64 hwcap names → manifest names, under the same rule. The Rust name can need several hwcaps: `aes` is AES
/// and PMULL, `sha2` is SHA-1 and SHA-256, `sha3` is SHA-3 and SHA-512, `neon` is FP and AdvSIMD, `fp16` is the
/// scalar and vector half-precision pair.
const AARCH64_FEATURES: &[(&[&str], &str)] = &[
    (&["aes", "pmull"], "aes"),
    (&["asimddp"], "dotprod"),
    (&["asimdrdm"], "rdm"),
    (&["atomics"], "lse"),
    (&["bf16"], "bf16"),
    (&["crc32"], "crc"),
    (&["dcpodp"], "dpb2"),
    (&["dcpop"], "dpb"),
    (&["fcma"], "fcma"),
    (&["flagm"], "flagm"),
    (&["fp", "asimd"], "neon"),
    (&["fphp", "asimdhp"], "fp16"),
    (&["i8mm"], "i8mm"),
    (&["ilrcpc"], "rcpc2"),
    (&["jscvt"], "jsconv"),
    (&["lrcpc"], "rcpc"),
    (&["paca"], "paca"),
    (&["pacg"], "pacg"),
    (&["sha1", "sha2"], "sha2"),
    (&["sha3", "sha512"], "sha3"),
    (&["sve"], "sve"),
    (&["sve2"], "sve2"),
];

/// The manifest feature names a `/proc/cpuinfo` text supports on `arch`, sorted and unique. With several processors
/// only flags every processor reports count; no flags line at all is no features.
pub(crate) fn normalise_cpu_features(cpuinfo: &str, arch: CpuArch) -> Vec<String> {
    let mut common: Option<BTreeSet<&str>> = None;
    for line in cpuinfo.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim_end() != arch.key() {
            continue;
        }
        let flags: BTreeSet<&str> = v.split_ascii_whitespace().collect();
        common = Some(match common {
            None => flags,
            Some(c) => c.intersection(&flags).copied().collect(),
        });
    }
    let Some(flags) = common else {
        return Vec::new();
    };
    let names: BTreeSet<&str> = arch
        .table()
        .iter()
        .filter(|(need, _)| need.iter().all(|f| flags.contains(f)))
        .map(|(_, name)| *name)
        .collect();
    names.into_iter().map(str::to_owned).collect()
}

/// The deployment profile of this build (SEAM-19 §3.28): the `generic` feature set is `generic-host`.
fn deployment_profile() -> DeploymentProfile {
    if cfg!(feature = "generic") {
        DeploymentProfile::GenericHost
    } else {
        DeploymentProfile::Bluefield
    }
}

/// Runs every probe once and builds the snapshot, or refuses naming every fact without a value.
///
/// # Errors
/// [`MissingFacts`] listing all of them (exit 78).
pub(crate) fn snapshot(p: &PlatformProber) -> Result<ProbeSnapshot, MissingFacts> {
    snapshot_for(p, deployment_profile())
}

/// [`snapshot`] with every fact it probed ([`report_for`] for this build's profile): the `--probe-facts` report.
pub(crate) fn report(p: &PlatformProber) -> (Vec<FactLine>, Result<ProbeSnapshot, MissingFacts>) {
    report_for(p, deployment_profile())
}

/// The card facts of a snapshot; all empty (and no DOCA) on a generic host, which has no card (SEAM-19 §3.28.1).
#[derive(Default)]
struct CardSnap {
    part_number: String,
    psid: String,
    generation: String,
    execution_mode: String,
    firmware: String,
    bsp: String,
    doca: Option<String>,
}

/// [`snapshot`] for `deployment_profile`: a `bluefield` build probes the card facts and no host facts; a
/// `generic-host` build probes the host facts (SEAM-19 OD-DEP-32 (a): instance type, CPU model) and no card facts.
/// Every fact the profile needs has a value, or the refusal names all the missing ones.
///
/// # Errors
/// [`MissingFacts`] listing all of them (exit 78).
pub(crate) fn snapshot_for(
    p: &PlatformProber,
    deployment_profile: DeploymentProfile,
) -> Result<ProbeSnapshot, MissingFacts> {
    report_for(p, deployment_profile).1
}

/// One probed fact as the snapshot read it: its name (the BOM record path where it has one) and its value in text
/// form, or why it has none.
pub(crate) type FactLine = (&'static str, Result<String, ProbeError>);

/// [`snapshot_for`] plus every fact it probed, in probe order, from the SAME reads (one read per source, so the lines
/// and the snapshot never disagree). The text form of a list fact (`cpu_features`) is its names joined by `,`, and of
/// an optional one (`doca.release`, the host facts) its value or `none`.
pub(crate) fn report_for(
    p: &PlatformProber,
    deployment_profile: DeploymentProfile,
) -> (Vec<FactLine>, Result<ProbeSnapshot, MissingFacts>) {
    let mut taken = Taken::default();
    let snapshot = snapshot_taking(p, deployment_profile, &mut taken);
    (taken.lines, snapshot)
}

/// The facts recorded while a snapshot is taken: every one in probe order, and the missing ones.
#[derive(Default)]
struct Taken {
    lines: Vec<FactLine>,
    missing: Vec<(&'static str, ProbeError)>,
}

fn snapshot_taking(
    p: &PlatformProber,
    deployment_profile: DeploymentProfile,
    m: &mut Taken,
) -> Result<ProbeSnapshot, MissingFacts> {
    let triple = take(m, "triple", p.triple());
    let host_class = match deployment_profile {
        DeploymentProfile::Bluefield => None,
        DeploymentProfile::GenericHost => triple
            .as_deref()
            .and_then(TargetTriple::parse)
            .map(|t| t.generic_host_class().to_owned()),
    };
    let os = take(m, "os", p.os());
    let kernel = take(m, "os.kernel", p.kernel());
    let glibc = take(m, "os.glibc", p.glibc());
    let systemd = take(m, "os.systemd", p.systemd());
    let cgroup_mode = take(m, "os.cgroup_mode", p.cgroup_mode());
    let cpu_features = take(m, "cpu_features", p.cpu_features());
    let (card, instance_type, cpu_model) = match deployment_profile {
        DeploymentProfile::Bluefield => {
            let part_number = take(m, "card.part_number", p.card("part_number"));
            let psid = take(m, "card.psid", p.card("psid"));
            let generation = take(m, "card.generation", p.card("generation"));
            let execution_mode = take(m, "card.execution_mode", p.card("execution_mode"));
            let firmware = take(m, "firmware", p.card("firmware"));
            let bsp = take(m, "os.bsp", p.card("bsp"));
            let doca = take(m, "doca.release", p.doca());
            let card = match (
                part_number,
                psid,
                generation,
                execution_mode,
                firmware,
                bsp,
                doca,
            ) {
                (
                    Some(part_number),
                    Some(psid),
                    Some(generation),
                    Some(execution_mode),
                    Some(firmware),
                    Some(bsp),
                    Some(doca),
                ) => Some(CardSnap {
                    part_number,
                    psid,
                    generation,
                    execution_mode,
                    firmware,
                    bsp,
                    doca,
                }),
                _ => None,
            };
            (card, Some(None), Some(None))
        }
        // SEAM-19 OD-DEP-32: default (a), a generic host is matched by its host facts, never by card facts it has not
        DeploymentProfile::GenericHost => (
            Some(CardSnap::default()),
            take(m, "host.instance_type", p.instance_type()),
            take(m, "host.cpu_model", p.cpu_model()),
        ),
    };
    // every value present, or the refusal naming all of the absent ones: never a partial snapshot with defaults
    match (
        triple,
        os,
        kernel,
        glibc,
        systemd,
        cgroup_mode,
        card,
        instance_type,
        cpu_model,
        cpu_features,
    ) {
        (
            Some(triple),
            Some(os),
            Some(kernel),
            Some(glibc),
            Some(systemd),
            Some(cgroup_mode),
            Some(card),
            Some(instance_type),
            Some(cpu_model),
            Some(cpu_features),
        ) if m.missing.is_empty() => Ok(ProbeSnapshot {
            deployment_profile,
            host_class,
            triple,
            cpu_features,
            os,
            kernel,
            glibc,
            bsp: card.bsp,
            doca: card.doca,
            card_part_number: card.part_number,
            card_psid: card.psid,
            card_generation: card.generation,
            execution_mode: card.execution_mode,
            firmware: card.firmware,
            systemd,
            cgroup_mode,
            instance_type,
            cpu_model,
        }),
        _ => Err(MissingFacts {
            facts: m.missing.clone(),
        }),
    }
}

/// A fact value's text form in a [`FactLine`].
trait Shown {
    fn shown(&self) -> String;
}

impl Shown for String {
    fn shown(&self) -> String {
        self.clone()
    }
}

impl Shown for Option<String> {
    fn shown(&self) -> String {
        self.clone().unwrap_or_else(|| "none".to_owned())
    }
}

impl Shown for Vec<String> {
    fn shown(&self) -> String {
        self.join(",")
    }
}

/// The value, or `None` with the fact recorded as missing (never a default in its place); either way the outcome is
/// recorded as the fact's line.
fn take<T: Shown>(m: &mut Taken, name: &'static str, r: Result<T, ProbeError>) -> Option<T> {
    match r {
        Ok(v) => {
            m.lines.push((name, Ok(v.shown())));
            Some(v)
        }
        Err(e) => {
            m.lines.push((name, Err(e)));
            m.missing.push((name, e));
            None
        }
    }
}

/// Reads at most `max` bytes of `path`. Not found is [`ProbeError::Absent`]; any other failure or a larger file is
/// [`ProbeError::Unreadable`].
fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, ProbeError> {
    let file = File::open(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => ProbeError::Absent,
        _ => ProbeError::Unreadable,
    })?;
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| ProbeError::Unreadable)?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > max) {
        return Err(ProbeError::Unreadable);
    }
    Ok(bytes)
}

/// The one item of `items` (a set counts distinct values, a list every occurrence): none is [`ProbeError::Absent`],
/// more than one [`ProbeError::Ambiguous`].
fn single<T>(items: impl IntoIterator<Item = T>) -> Result<T, ProbeError> {
    let mut it = items.into_iter();
    match (it.next(), it.next()) {
        (Some(v), None) => Ok(v),
        (None, _) => Err(ProbeError::Absent),
        (Some(_), Some(_)) => Err(ProbeError::Ambiguous),
    }
}

/// A non-empty value of printable ASCII with no whitespace (never an empty fact).
fn one_token(s: &str) -> Result<String, ProbeError> {
    if !s.is_empty() && s.bytes().all(|c| c.is_ascii_graphic()) {
        Ok(s.to_owned())
    } else {
        Err(ProbeError::Unreadable)
    }
}

/// A part number or DOCA release as its file holds it: one trailing newline removed (nothing else), then non-empty,
/// at most [`MAX_FACT`] bytes, printable ASCII only; else unreadable (never an empty fact, never trimmed further).
fn bounded_fact(t: &str) -> Result<String, ProbeError> {
    let v = t.strip_suffix('\n').unwrap_or(t);
    if !v.is_empty() && v.len() <= MAX_FACT && v.bytes().all(|c| (b' '..=b'~').contains(&c)) {
        Ok(v.to_owned())
    } else {
        Err(ProbeError::Unreadable)
    }
}

/// Exactly `^[0-9]+(\.[0-9]+)+$`: two or more non-empty digit runs joined by single dots.
fn is_dotted_release(v: &str) -> bool {
    let mut parts = v.split('.');
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    let first = parts.next().is_some_and(all_digits);
    let mut rest = 0usize;
    for p in parts {
        if !all_digits(p) {
            return false;
        }
        rest += 1;
    }
    first && rest >= 1
}

/// A host-PF representor's `phys_port_name`, exactly `c<N>pf<M>` (`c1pf0`); a VF or SF representor (`c1pf0vf0`,
/// `pf0sf0`) or an uplink (`p0`) is not one.
fn is_host_pf_port_name(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    name.strip_prefix('c')
        .and_then(|rest| rest.split_once("pf"))
        .is_some_and(|(n, m)| digits(n) && digits(m))
}

/// An os-release(5) value: double-quoted (with `\$`, `\"`, `\\` and `` \` `` escapes), single-quoted (literal), or
/// bare. An unterminated quote is malformed.
fn os_release_unquote(v: &str) -> Option<String> {
    if let Some(inner) = v.strip_prefix('"') {
        let inner = inner.strip_suffix('"')?;
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next()? {
                    e @ ('$' | '"' | '\\' | '`') => out.push(e),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                },
                '"' => return None,
                c => out.push(c),
            }
        }
        Some(out)
    } else if let Some(inner) = v.strip_prefix('\'') {
        let inner = inner.strip_suffix('\'')?;
        (!inner.contains('\'')).then(|| inner.to_owned())
    } else {
        Some(v.to_owned())
    }
}

/// The value of `key` in os-release text. A key given twice is ambiguous, whatever its values (nv-stx's P3.5 ruling:
/// keyed on the key, never on the set of values).
fn os_release_value(text: &str, key: &str) -> Result<String, ProbeError> {
    let mut found: Vec<&str> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k == key
        {
            found.push(v);
        }
    }
    match found.as_slice() {
        [] => Err(ProbeError::Absent),
        [v] => one_token(&os_release_unquote(v).ok_or(ProbeError::Unreadable)?),
        _ => Err(ProbeError::Ambiguous),
    }
}

/// Every `X.Y[.Z]` that follows `release version ` in `bytes` (glibc's version banner), one entry per occurrence:
/// the banner must appear exactly once (A4), so a repeated banner, even of one version, is ambiguous.
fn release_versions(bytes: &[u8]) -> Vec<String> {
    const NEEDLE: &[u8] = b"release version ";
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(off) = bytes
        .get(i..)
        .and_then(|rest| rest.windows(NEEDLE.len()).position(|w| w == NEEDLE))
    {
        let start = i + off + NEEDLE.len();
        let tail = bytes.get(start..).unwrap_or_default();
        let len = tail
            .iter()
            .position(|c| !(c.is_ascii_digit() || *c == b'.'))
            .unwrap_or(tail.len());
        let v = String::from_utf8_lossy(tail.get(..len).unwrap_or_default());
        let v = v.trim_end_matches('.');
        // X.Y at least: digits, one or more dots, no empty part (never an empty value)
        let parts: Vec<&str> = v.split('.').collect();
        if parts.len() >= 2 && parts.iter().all(|p| !p.is_empty()) {
            out.push(v.to_owned());
        }
        i = start;
    }
    out
}
