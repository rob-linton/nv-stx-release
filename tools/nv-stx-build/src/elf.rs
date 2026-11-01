//! ELF facts and the artifact ELF checks (SEAM-01 CT-WS-08; INV-WS-01, -09, -31, -32). Moved from `tools/xtask`
//! `dist` in 0.15 (INV-WS-56); [`elf_errors`] returns the messages `xtask`'s `check_elf` reported, in the same order.

use anyhow::{Context, Result};

/// ELF facts checked by dist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfFacts {
    /// `AArch64` or `X86_64`.
    pub machine: String,
    /// DT_NEEDED.
    pub needed: Vec<String>,
    /// GLIBC_* version requirements.
    pub glibc: Vec<String>,
    /// GNU build-id (hex).
    pub build_id: Option<String>,
}

/// Reads the ELF facts of a binary.
pub fn elf_facts(data: &[u8]) -> Result<ElfFacts> {
    use object::read::elf::{Dyn, ElfFile64, FileHeader};
    use object::{Endianness, Object};
    let elf = ElfFile64::<Endianness>::parse(data).context("not a 64-bit ELF file")?;
    let endian = elf.endian();
    let machine = match elf.elf_header().e_machine(endian) {
        object::elf::EM_AARCH64 => "AArch64".to_owned(),
        object::elf::EM_X86_64 => "X86_64".to_owned(),
        other => format!("EM_{other}"),
    };
    let st = elf.elf_section_table();
    let mut needed = Vec::new();
    if let Some((dyns, link)) = st.dynamic(endian, data)? {
        let strings = st.strings(endian, data, link)?;
        for d in dyns {
            if d.tag(endian) == object::elf::DT_NEEDED {
                needed.push(String::from_utf8_lossy(d.string(endian, strings)?).into_owned());
            }
        }
    }
    let mut glibc = Vec::new();
    if let Some((mut it, link)) = st.gnu_verneed(endian, data)? {
        let strings = st.strings(endian, data, link)?;
        while let Some((_vn, mut aux)) = it.next()? {
            while let Some(a) = aux.next()? {
                let n = String::from_utf8_lossy(a.name(endian, strings)?).into_owned();
                if n.starts_with("GLIBC_") {
                    glibc.push(n);
                }
            }
        }
    }
    let build_id = elf
        .build_id()?
        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect());
    needed.sort();
    glibc.sort();
    glibc.dedup();
    Ok(ElfFacts {
        machine,
        needed,
        glibc,
        build_id,
    })
}

fn glibc_version(s: &str) -> Option<(u32, u32)> {
    let v = s.strip_prefix("GLIBC_")?;
    let mut it = v.split('.');
    Some((
        it.next()?.parse().ok()?,
        it.next().and_then(|x| x.parse().ok()).unwrap_or(0),
    ))
}

/// Highest GLIBC version required.
pub fn glibc_max(f: &ElfFacts) -> String {
    f.glibc
        .iter()
        .filter_map(|g| glibc_version(g).map(|v| (v, g)))
        .max()
        .map(|(_, g)| g.clone())
        .unwrap_or_default()
}

/// ELF `NEEDED` allowlist: glibc libraries plus the GCC unwinder runtime (INV-WS-09; the exact list recorded from the
/// real artifacts at M0).
pub const NEEDED_ALLOW: &[&str] = &[
    "libc.so.6",
    "libm.so.6",
    "libgcc_s.so.1",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libutil.so.1",
    "ld-linux-aarch64.so.1",
    "ld-linux-x86-64.so.2",
];

/// CT-WS-08: machine matches the target, GLIBC ≤ 2.35, NEEDED in the allowlist, build-id present. Returns the
/// violations; empty means the ELF passes.
pub fn elf_errors(f: &ElfFacts, target: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let want = if target.starts_with("aarch64") {
        "AArch64"
    } else if target.starts_with("x86_64") {
        "X86_64"
    } else {
        "?"
    };
    if f.machine != want {
        errors.push(format!(
            "INV-WS-01: ELF machine {} but target {target} needs {want}",
            f.machine
        ));
    }
    if target.ends_with("linux-gnu") {
        for g in &f.glibc {
            if glibc_version(g).is_some_and(|v| v > (2, 35)) {
                errors.push(format!(
                    "INV-WS-31: requires {g} > GLIBC_2.35 (the card's floor)"
                ));
            }
        }
    }
    for n in &f.needed {
        if !NEEDED_ALLOW.contains(&n.as_str()) {
            errors.push(format!("INV-WS-09: NEEDED {n} is outside the allowlist"));
        }
    }
    if f.build_id.is_none() {
        errors.push("INV-WS-32: no GNU build-id".to_owned());
    }
    errors
}
