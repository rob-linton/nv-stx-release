//! Off-card verification of the pinned PingCAP artifacts (`tests/benchmarks/m0/tikv-pd-METHOD.md` §1.1, §2.1).
//! Fail closed: any mismatch is an error. The ed25519 manifest-signature chain is not verified here yet (method §2.1
//! step 2 names it as the remaining step); until then the pinned sha256 values below are the trust anchor.

use object::read::elf::{Dyn as _, ElfFile64, FileHeader as _};
use object::{Endianness, Object as _, ObjectSection as _};

/// A release platform of the tiup mirror and the ELF machine its binaries carry.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Platform {
    /// The manifest's platform key (`linux/arm64`).
    pub(crate) key: &'static str,
    /// The tarball name's architecture (`arm64`).
    pub(crate) tar_arch: &'static str,
    pub(crate) e_machine: u16,
    pub(crate) arch: &'static str,
}

pub(crate) const LINUX_ARM64: Platform = Platform {
    key: "linux/arm64",
    tar_arch: "arm64",
    e_machine: object::elf::EM_AARCH64.0,
    arch: "AArch64",
};

/// D35 (generic-host x86_64): the same release for the x86_64 EC2 bed (method §1.1).
pub(crate) const LINUX_AMD64: Platform = Platform {
    key: "linux/amd64",
    tar_arch: "amd64",
    e_machine: object::elf::EM_X86_64.0,
    arch: "x86-64",
};

/// The platform this binary verifies for: its own architecture (the bed runs the verifier built for itself).
pub(crate) fn host_platform() -> Option<&'static Platform> {
    if cfg!(target_arch = "aarch64") {
        Some(&LINUX_ARM64)
    } else if cfg!(target_arch = "x86_64") {
        Some(&LINUX_AMD64)
    } else {
        None
    }
}

/// One component's pinned tarball and binary rules on one platform.
pub(crate) struct PlatformPin {
    pub(crate) platform: &'static Platform,
    pub(crate) tar_len: u64,
    pub(crate) tar_sha256: &'static str,
    pub(crate) needed: &'static [&'static str],
}

/// One pinned component (method §1.1).
pub(crate) struct Pin {
    pub(crate) component: &'static str,
    pub(crate) version: &'static str,
    pub(crate) manifest_version: u64,
    pub(crate) binary: &'static str,
    pub(crate) platforms: &'static [PlatformPin],
}

impl Pin {
    pub(crate) fn on(&self, p: &Platform) -> Option<&PlatformPin> {
        self.platforms.iter().find(|pp| pp.platform == p)
    }
}

// The amd64 values were read on 2 November 2026 from the same pinned manifests (7327.tikv.json, 7875.pd.json at
// https://tiup-mirrors.pingcap.com/; their arm64 entries equal the arm64 pins below), and the downloaded tarballs'
// length and sha256 equal them; NEEDED and GLIBC from `readelf` on the extracted binaries.
pub(crate) const PINS: &[Pin] = &[
    Pin {
        component: "tikv",
        version: "v8.5.8",
        manifest_version: 7327,
        binary: "tikv-server",
        platforms: &[
            PlatformPin {
                platform: &LINUX_ARM64,
                tar_len: 421_225_932,
                tar_sha256: "24b73d3bc8af3258177e36242179753fa509c07b8b987b611cdf91d08c28e706",
                needed: &[
                    "libdl.so.2",
                    "libgcc_s.so.1",
                    "libpthread.so.0",
                    "libm.so.6",
                    "libc.so.6",
                    "ld-linux-aarch64.so.1",
                ],
            },
            PlatformPin {
                platform: &LINUX_AMD64,
                tar_len: 421_317_318,
                tar_sha256: "34eac1f0e794aa72039766174e691af4d4488286d7cabb7c0585766b03ffeed6",
                needed: &[
                    "libdl.so.2",
                    "libgcc_s.so.1",
                    "librt.so.1",
                    "libpthread.so.0",
                    "libm.so.6",
                    "libc.so.6",
                    "ld-linux-x86-64.so.2",
                ],
            },
        ],
    },
    Pin {
        component: "pd",
        version: "v8.5.8",
        manifest_version: 7875,
        binary: "pd-server",
        platforms: &[
            PlatformPin {
                platform: &LINUX_ARM64,
                tar_len: 62_306_832,
                tar_sha256: "29fc1334cfae384741ab27cb53df60ea8cbc1174273b395f1722319c6a9f40b9",
                needed: &[
                    "libresolv.so.2",
                    "libpthread.so.0",
                    "libdl.so.2",
                    "libm.so.6",
                    "libc.so.6",
                ],
            },
            PlatformPin {
                platform: &LINUX_AMD64,
                tar_len: 65_838_166,
                tar_sha256: "ab07f7bc2f0285c30c047f933a54b95a6552d8a73e7302e6bf3ddeb567ff5750",
                needed: &[
                    "libresolv.so.2",
                    "libpthread.so.0",
                    "libdl.so.2",
                    "libm.so.6",
                    "libc.so.6",
                ],
            },
        ],
    },
];

/// Card glibc (Ubuntu 22.04): no binary may need a newer symbol version (SEAM-01 INV-WS-31 applied to third-party
/// runtimes).
pub(crate) const MAX_GLIBC: (u32, u32) = (2, 35);

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// timestamp → snapshot → component manifest → tarball, all by length and sha256 (method §2.1 step 2).
pub(crate) fn check_chain(
    pin: &Pin,
    pp: &PlatformPin,
    timestamp: &[u8],
    snapshot: &[u8],
    manifest: &[u8],
    tarball: &[u8],
) -> Result<(), String> {
    let ts: serde_json::Value =
        serde_json::from_slice(timestamp).map_err(|e| format!("timestamp.json: {e}"))?;
    let snap_meta = &ts["signed"]["meta"]["/snapshot.json"];
    let want = snap_meta["hashes"]["sha256"]
        .as_str()
        .ok_or("timestamp has no snapshot hash")?;
    if sha256_hex(snapshot) != want || Some(snapshot.len() as u64) != snap_meta["length"].as_u64() {
        return Err("snapshot.json does not match timestamp.json".into());
    }
    let sn: serde_json::Value =
        serde_json::from_slice(snapshot).map_err(|e| format!("snapshot.json: {e}"))?;
    let entry = &sn["signed"]["meta"][format!("/{}.json", pin.component)];
    if entry["version"].as_u64() != Some(pin.manifest_version) {
        return Err(format!(
            "snapshot lists {} manifest version {:?}, pinned {}",
            pin.component, entry["version"], pin.manifest_version
        ));
    }
    if entry["length"].as_u64() != Some(manifest.len() as u64) {
        return Err(format!(
            "{} manifest length does not match the snapshot",
            pin.component
        ));
    }
    let m: serde_json::Value =
        serde_json::from_slice(manifest).map_err(|e| format!("manifest: {e}"))?;
    let key = pp.platform.key;
    let e = &m["signed"]["platforms"][key][pin.version];
    let sha = e["hashes"]["sha256"]
        .as_str()
        .ok_or_else(|| format!("manifest has no {key} entry for the pinned version"))?;
    if e["yanked"].as_bool() == Some(true) {
        return Err(format!("{} {} is yanked", pin.component, pin.version));
    }
    if sha != pp.tar_sha256 || e["length"].as_u64() != Some(pp.tar_len) {
        return Err(format!(
            "{} {key} manifest entry differs from the pin",
            pin.component
        ));
    }
    if tarball.len() as u64 != pp.tar_len || sha256_hex(tarball) != pp.tar_sha256 {
        return Err(format!(
            "{} {key} tarball does not match the pin",
            pin.component
        ));
    }
    Ok(())
}

/// Facts the method checks on a binary.
#[derive(Debug)]
pub(crate) struct ElfFacts {
    pub(crate) e_machine: u16,
    pub(crate) max_glibc: Option<(u32, u32)>,
    pub(crate) needed: Vec<String>,
}

pub(crate) fn elf_facts(data: &[u8]) -> Result<ElfFacts, String> {
    let elf =
        ElfFile64::<Endianness>::parse(data).map_err(|e| format!("not an ELF64 file: {e}"))?;
    let endian = elf.endian();
    let header = elf.elf_header();
    let e_machine = header.e_machine(endian).0;
    let mut needed = Vec::new();
    let sections = header.sections(endian, data).map_err(|e| e.to_string())?;
    if let Some((dyns, link)) = sections.dynamic(endian, data).map_err(|e| e.to_string())? {
        let strings = sections
            .strings(endian, data, link)
            .map_err(|e| e.to_string())?;
        for d in dyns {
            if d.tag(endian) == object::elf::DT_NEEDED {
                let name = d.string(endian, strings).map_err(|e| e.to_string())?;
                needed.push(String::from_utf8_lossy(name).into_owned());
            }
        }
    }
    // version-need names (GLIBC_x.y) live in .dynstr
    let mut max_glibc = None;
    if let Some(s) = elf.section_by_name(".dynstr") {
        let bytes = s.data().map_err(|e| e.to_string())?;
        for name in bytes.split(|b| *b == 0) {
            if let Some(v) = name.strip_prefix(b"GLIBC_").and_then(parse_ver) {
                max_glibc = max_glibc.max(Some(v));
            }
        }
    }
    Ok(ElfFacts {
        e_machine,
        max_glibc,
        needed,
    })
}

fn parse_ver(b: &[u8]) -> Option<(u32, u32)> {
    let s = std::str::from_utf8(b).ok()?;
    let mut it = s.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next().map_or(Some(0), |m| m.parse().ok())?;
    Some((major, minor))
}

/// Applies the method's binary rules to `facts`, for the platform `pp` pins.
pub(crate) fn check_elf(pin: &Pin, pp: &PlatformPin, facts: &ElfFacts) -> Result<(), String> {
    if facts.e_machine != pp.platform.e_machine {
        return Err(format!(
            "{} is not an {} binary (e_machine {})",
            pin.binary, pp.platform.arch, facts.e_machine
        ));
    }
    match facts.max_glibc {
        Some(v) if v > MAX_GLIBC => {
            return Err(format!("{} needs GLIBC_{}.{} > 2.35", pin.binary, v.0, v.1));
        }
        None if !facts.needed.is_empty() => {
            return Err(format!("{}: no GLIBC version found", pin.binary));
        }
        _ => {}
    }
    if let Some(n) = facts
        .needed
        .iter()
        .find(|n| !pp.needed.contains(&n.as_str()))
    {
        return Err(format!("{} needs {n}, outside the allowlist", pin.binary));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A manifest chain whose `platform` entry pins `tar`; the other platform's entry pins `other`.
    fn fixture(
        platform: &'static Platform,
        tar: &[u8],
        other: &[u8],
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>, Pin) {
        let leak = |b: &[u8]| -> &'static str { Box::leak(sha256_hex(b).into_boxed_str()) };
        let other_platform = if platform == &LINUX_ARM64 {
            &LINUX_AMD64
        } else {
            &LINUX_ARM64
        };
        let pps: &'static [PlatformPin] = Box::leak(Box::new([
            PlatformPin {
                platform,
                tar_len: tar.len() as u64,
                tar_sha256: leak(tar),
                needed: &["libc.so.6"],
            },
            PlatformPin {
                platform: other_platform,
                tar_len: other.len() as u64,
                tar_sha256: leak(other),
                needed: &["libc.so.6"],
            },
        ]));
        let pin = Pin {
            component: "pd",
            version: "v8.5.8",
            manifest_version: 7,
            binary: "pd-server",
            platforms: pps,
        };
        let manifest = serde_json::json!({"signed": {"platforms": {
            platform.key: {"v8.5.8": {"hashes": {"sha256": leak(tar)}, "length": tar.len(), "yanked": false}},
            other_platform.key: {"v8.5.8": {"hashes": {"sha256": leak(other)}, "length": other.len(), "yanked": false}}}}})
        .to_string()
        .into_bytes();
        let snapshot = serde_json::json!({"signed": {"meta": {"/pd.json": {"version": 7, "length": manifest.len()}}}})
            .to_string()
            .into_bytes();
        let ts = serde_json::json!({"signed": {"meta": {"/snapshot.json": {
            "hashes": {"sha256": sha256_hex(&snapshot)}, "length": snapshot.len()}}}})
        .to_string()
        .into_bytes();
        (ts, snapshot, manifest, pin)
    }

    #[test]
    fn chain_accepts_the_pinned_bytes_and_rejects_one_flipped_byte() {
        for platform in [&LINUX_ARM64, &LINUX_AMD64] {
            let tar = format!("pretend {} tarball bytes", platform.tar_arch).into_bytes();
            let other = b"the other platform's tarball".to_vec();
            let (ts, sn, m, pin) = fixture(platform, &tar, &other);
            let pp = pin.on(platform).unwrap();
            assert_eq!(check_chain(&pin, pp, &ts, &sn, &m, &tar), Ok(()));
            let mut bad = tar.clone();
            bad[0] ^= 1;
            assert!(check_chain(&pin, pp, &ts, &sn, &m, &bad).is_err());
            let mut bad_sn = sn.clone();
            bad_sn.push(b' ');
            assert!(check_chain(&pin, pp, &ts, &bad_sn, &m, &tar).is_err());
            // D35: the other platform's (valid) tarball is refused under this platform's pin
            assert!(check_chain(&pin, pp, &ts, &sn, &m, &other).is_err());
        }
    }

    /// The pins carry both platforms with the method's values; the arm64 ones are unchanged.
    #[test]
    fn pins_cover_both_platforms() {
        for pin in PINS {
            let arm = pin.on(&LINUX_ARM64).unwrap();
            let amd = pin.on(&LINUX_AMD64).unwrap();
            assert_ne!(arm.tar_sha256, amd.tar_sha256);
            assert!(arm.tar_sha256.len() == 64 && amd.tar_sha256.len() == 64);
        }
        assert_eq!(
            PINS[0].on(&LINUX_ARM64).unwrap().tar_sha256,
            "24b73d3bc8af3258177e36242179753fa509c07b8b987b611cdf91d08c28e706"
        );
        assert_eq!(
            PINS[1].on(&LINUX_ARM64).unwrap().tar_sha256,
            "29fc1334cfae384741ab27cb53df60ea8cbc1174273b395f1722319c6a9f40b9"
        );
        assert!(host_platform().is_some());
    }

    #[test]
    fn sha256_known_answer() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn elf_rules() {
        let pin = &PINS[1];
        for (pp, machine, wrong) in [
            (
                pin.on(&LINUX_ARM64).unwrap(),
                object::elf::EM_AARCH64.0,
                object::elf::EM_X86_64.0,
            ),
            (
                pin.on(&LINUX_AMD64).unwrap(),
                object::elf::EM_X86_64.0,
                object::elf::EM_AARCH64.0,
            ),
        ] {
            let ok = ElfFacts {
                e_machine: machine,
                max_glibc: Some((2, 17)),
                needed: vec!["libc.so.6".into()],
            };
            assert!(check_elf(pin, pp, &ok).is_ok());
            // the machine is keyed by the platform: the other architecture's binary is refused
            assert!(
                check_elf(
                    pin,
                    pp,
                    &ElfFacts {
                        e_machine: wrong,
                        ..ok_clone(&ok)
                    }
                )
                .is_err()
            );
            assert!(
                check_elf(
                    pin,
                    pp,
                    &ElfFacts {
                        max_glibc: Some((2, 36)),
                        ..ok_clone(&ok)
                    }
                )
                .is_err()
            );
            assert!(
                check_elf(
                    pin,
                    pp,
                    &ElfFacts {
                        needed: vec!["libssl.so.3".into()],
                        ..ok_clone(&ok)
                    }
                )
                .is_err()
            );
        }
        // the x86_64 tikv needs librt.so.1, which only its own allowlist names
        let tikv = &PINS[0];
        let librt = ElfFacts {
            e_machine: object::elf::EM_X86_64.0,
            max_glibc: Some((2, 17)),
            needed: vec!["librt.so.1".into()],
        };
        assert!(check_elf(tikv, tikv.on(&LINUX_AMD64).unwrap(), &librt).is_ok());
        let arm_librt = ElfFacts {
            e_machine: object::elf::EM_AARCH64.0,
            ..ok_clone(&librt)
        };
        assert!(check_elf(tikv, tikv.on(&LINUX_ARM64).unwrap(), &arm_librt).is_err());
        assert_eq!(parse_ver(b"2.17"), Some((2, 17)));
        assert_eq!(parse_ver(b"PRIVATE"), None);
        assert!(elf_facts(b"not an elf").is_err());
    }

    fn ok_clone(f: &ElfFacts) -> ElfFacts {
        ElfFacts {
            e_machine: f.e_machine,
            max_glibc: f.max_glibc,
            needed: f.needed.clone(),
        }
    }

    #[test]
    fn this_test_binary_is_parsed() {
        // the running test executable is a real ELF64 of the host architecture: its machine is the host platform's
        // (the positive cases against the PingCAP binaries run with `verify` on each architecture)
        let exe = std::fs::read("/proc/self/exe").unwrap();
        let f = elf_facts(&exe).unwrap();
        assert!(f.needed.iter().any(|n| n.starts_with("libc.so")));
        assert!(f.max_glibc.is_some());
        assert_eq!(Some(f.e_machine), host_platform().map(|p| p.e_machine));
    }
}
