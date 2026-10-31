//! Off-card verification of the pinned PingCAP artifacts (`tests/benchmarks/m0/tikv-pd-METHOD.md` §1.1, §2.1).
//! Fail closed: any mismatch is an error. The ed25519 manifest-signature chain is not verified here yet (method §2.1
//! step 2 names it as the remaining step); until then the pinned sha256 values below are the trust anchor.

use object::read::elf::{Dyn as _, ElfFile64, FileHeader as _};
use object::{Endianness, Object as _, ObjectSection as _};

/// One pinned component (method §1.1).
pub(crate) struct Pin {
    pub(crate) component: &'static str,
    pub(crate) version: &'static str,
    pub(crate) manifest_version: u64,
    pub(crate) tar_len: u64,
    pub(crate) tar_sha256: &'static str,
    pub(crate) binary: &'static str,
    pub(crate) needed: &'static [&'static str],
}

pub(crate) const PINS: &[Pin] = &[
    Pin {
        component: "tikv",
        version: "v8.5.8",
        manifest_version: 7327,
        tar_len: 421_225_932,
        tar_sha256: "24b73d3bc8af3258177e36242179753fa509c07b8b987b611cdf91d08c28e706",
        binary: "tikv-server",
        needed: &[
            "libdl.so.2",
            "libgcc_s.so.1",
            "libpthread.so.0",
            "libm.so.6",
            "libc.so.6",
            "ld-linux-aarch64.so.1",
        ],
    },
    Pin {
        component: "pd",
        version: "v8.5.8",
        manifest_version: 7875,
        tar_len: 62_306_832,
        tar_sha256: "29fc1334cfae384741ab27cb53df60ea8cbc1174273b395f1722319c6a9f40b9",
        binary: "pd-server",
        needed: &[
            "libresolv.so.2",
            "libpthread.so.0",
            "libdl.so.2",
            "libm.so.6",
            "libc.so.6",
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
    let e = &m["signed"]["platforms"]["linux/arm64"][pin.version];
    let sha = e["hashes"]["sha256"]
        .as_str()
        .ok_or("manifest has no linux/arm64 entry for the pinned version")?;
    if e["yanked"].as_bool() == Some(true) {
        return Err(format!("{} {} is yanked", pin.component, pin.version));
    }
    if sha != pin.tar_sha256 || e["length"].as_u64() != Some(pin.tar_len) {
        return Err(format!(
            "{} manifest entry differs from the pin",
            pin.component
        ));
    }
    if tarball.len() as u64 != pin.tar_len || sha256_hex(tarball) != pin.tar_sha256 {
        return Err(format!("{} tarball does not match the pin", pin.component));
    }
    Ok(())
}

/// Facts the method checks on a binary.
#[derive(Debug)]
pub(crate) struct ElfFacts {
    pub(crate) aarch64: bool,
    pub(crate) max_glibc: Option<(u32, u32)>,
    pub(crate) needed: Vec<String>,
}

pub(crate) fn elf_facts(data: &[u8]) -> Result<ElfFacts, String> {
    let elf =
        ElfFile64::<Endianness>::parse(data).map_err(|e| format!("not an ELF64 file: {e}"))?;
    let endian = elf.endian();
    let header = elf.elf_header();
    let aarch64 = header.e_machine(endian) == object::elf::EM_AARCH64;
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
        aarch64,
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

/// Applies the method's binary rules to `facts`.
pub(crate) fn check_elf(pin: &Pin, facts: &ElfFacts) -> Result<(), String> {
    if !facts.aarch64 {
        return Err(format!("{} is not an AArch64 binary", pin.binary));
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
        .find(|n| !pin.needed.contains(&n.as_str()))
    {
        return Err(format!("{} needs {n}, outside the allowlist", pin.binary));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(tar: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>, Pin) {
        let pin = Pin {
            component: "pd",
            version: "v8.5.8",
            manifest_version: 7,
            tar_len: tar.len() as u64,
            tar_sha256: Box::leak(sha256_hex(tar).into_boxed_str()),
            binary: "pd-server",
            needed: &["libc.so.6"],
        };
        let manifest = serde_json::json!({"signed": {"platforms": {"linux/arm64": {"v8.5.8": {
            "hashes": {"sha256": pin.tar_sha256}, "length": pin.tar_len, "yanked": false}}}}})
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
        let tar = b"pretend tarball bytes".to_vec();
        let (ts, sn, m, pin) = fixture(&tar);
        assert_eq!(check_chain(&pin, &ts, &sn, &m, &tar), Ok(()));
        let mut bad = tar.clone();
        bad[0] ^= 1;
        assert!(check_chain(&pin, &ts, &sn, &m, &bad).is_err());
        let mut bad_sn = sn.clone();
        bad_sn.push(b' ');
        assert!(check_chain(&pin, &ts, &bad_sn, &m, &tar).is_err());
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
        let ok = ElfFacts {
            aarch64: true,
            max_glibc: Some((2, 17)),
            needed: vec!["libc.so.6".into()],
        };
        assert!(check_elf(pin, &ok).is_ok());
        assert!(
            check_elf(
                pin,
                &ElfFacts {
                    aarch64: false,
                    ..ok_clone(&ok)
                }
            )
            .is_err()
        );
        assert!(
            check_elf(
                pin,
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
                &ElfFacts {
                    needed: vec!["libssl.so.3".into()],
                    ..ok_clone(&ok)
                }
            )
            .is_err()
        );
        assert_eq!(parse_ver(b"2.17"), Some((2, 17)));
        assert_eq!(parse_ver(b"PRIVATE"), None);
        assert!(elf_facts(b"not an elf").is_err());
    }

    fn ok_clone(f: &ElfFacts) -> ElfFacts {
        ElfFacts {
            aarch64: f.aarch64,
            max_glibc: f.max_glibc,
            needed: f.needed.clone(),
        }
    }

    #[test]
    fn this_test_binary_is_parsed() {
        // the running test executable is a real ELF64 of the host architecture: facts are read, and on x86_64 the
        // AArch64 rule rejects it (the positive AArch64 case runs against the PingCAP binaries on the builder)
        let exe = std::fs::read("/proc/self/exe").unwrap();
        let f = elf_facts(&exe).unwrap();
        assert!(f.needed.iter().any(|n| n.starts_with("libc.so")));
        assert!(f.max_glibc.is_some());
        assert_eq!(f.aarch64, cfg!(target_arch = "aarch64"));
    }
}
