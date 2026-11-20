//! Generator `vendor-pins` (SEAM-19 §3.28.2 step 7, D35 item 2): `native/nvidia-shim/vendor-pins.toml` (SEAM-10 §3.13)
//! and the shim's CMake target → `crates/nv-stx-package/src/generated/vendor_pins.rs`.
//!
//! The output is one sorted, deduplicated `&[&str]`, the vendor-pins name set the package verifier refuses on a
//! `generic-host` artifact. For every `[profile.*.libs]` entry of every profile it holds the entry's key (`libdoca_dma`),
//! the key's artifact-name form (`_` → `-`, `libdoca-dma`: a manifest or dependency `name` is `^[a-z0-9-]{1,64}$`, so
//! the key itself can never be one when it holds `_`), its `soname` and its `file`, except the keys in
//! [`EXCLUDED_KEYS`] (libnuma, libnl-3, libnl-route-3, liburing), left out in all four forms (owner ruling nv-stx,
//! 12 Nov 2026; liburing XO 20 Nov 2026);
//! every other pin joins the set. The NVIDIA shim gets the same four forms from its CMake target (`OUTPUT_NAME`,
//! `SOVERSION`, `VERSION` in `native/nvidia-shim/CMakeLists.txt`); SEAM-10 §3.2 names no native-dependency artifact name
//! for the shim yet, so its library names stand in for one.
//!
//! The header's `source` is `vendor-pins.toml`; a change to the CMake target is caught by `--check`, which re-runs the
//! generator and compares the output byte for byte. The generator fails on a profile without a `libs` table entry
//! carrying a `soname`, on a name that is not one printable line free of `"` and `\`, on no libraries at all, and on a
//! CMake file whose shim target it cannot read.

use crate::codegen::header_for;
use crate::util::read;
use anyhow::{Context, Result, bail};
use regex::Regex;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

/// Generator name in the header.
pub const NAME: &str = "vendor-pins";
/// Generator version in the header.
pub const VERSION: &str = "1";
/// Output directory.
pub const OUT_DIR: &str = "crates/nv-stx-package/src/generated";
/// Source pins (SEAM-10 §3.13).
pub const SOURCE: &str = "native/nvidia-shim/vendor-pins.toml";
/// The shim's build file: its library names.
pub const SHIM_CMAKE: &str = "native/nvidia-shim/CMakeLists.txt";

/// A name rendered into a string literal: printable, one line, no `"` or `\`, non-empty.
fn literal_safe(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(char::is_control) && !s.contains(['"', '\\'])
}

/// `[profile.*.libs]` keys left out of the set, in all four forms: general Linux libraries pinned only as transitive
/// dependencies of the card build, not the RDMA/cuObject/DOCA stack that SEAM-19 D35.1 bars from generic-host
/// artifacts (owner ruling nv-stx, 12 Nov 2026; liburing, which a generic host may link too, XO ruling of 20 Nov 2026);
/// every other pin joins the set (fail closed).
pub const EXCLUDED_KEYS: [&str; 4] = ["libnuma", "libnl-3", "libnl-route-3", "liburing"];

/// The four forms of one library: key, its artifact-name form, soname, file.
fn forms(key: &str, soname: &str, file: &str) -> [String; 4] {
    [
        key.to_owned(),
        key.replace('_', "-"),
        soname.to_owned(),
        file.to_owned(),
    ]
}

/// The pinned libraries of every profile, as their four forms; fails on a malformed entry or no library.
fn pinned_libs(text: &str) -> Result<BTreeSet<String>> {
    let v: toml::Value = toml::from_str(text).with_context(|| format!("{SOURCE}: not TOML"))?;
    let mut set = BTreeSet::new();
    let profiles = v
        .get("profile")
        .and_then(toml::Value::as_table)
        .with_context(|| format!("{SOURCE}: no [profile.*] table"))?;
    for (pname, p) in profiles {
        let Some(libs) = p.get("libs") else {
            continue;
        };
        let libs = libs
            .as_table()
            .with_context(|| format!("{SOURCE}: profile.{pname}.libs is not a table"))?;
        for (key, lib) in libs {
            if EXCLUDED_KEYS.contains(&key.as_str()) {
                continue;
            }
            let field = |f: &str| {
                lib.get(f).and_then(toml::Value::as_str).with_context(|| {
                    format!("{SOURCE}: profile.{pname}.libs.{key} has no string `{f}`")
                })
            };
            for s in forms(key, field("soname")?, field("file")?) {
                if !literal_safe(&s) {
                    bail!("{SOURCE}: profile.{pname}.libs.{key}: {s:?} is not one printable line");
                }
                set.insert(s);
            }
        }
    }
    if set.is_empty() {
        bail!("{SOURCE}: no [profile.*.libs] entry: the set would be empty");
    }
    Ok(set)
}

/// The shim's four library forms from its CMake target: `lib<OUTPUT_NAME>`, its name form, `.so.<SOVERSION>` and
/// `.so.<VERSION>`.
fn shim_names(cmake: &str) -> Result<[String; 4]> {
    let re = Regex::new(
        r"set_target_properties\(\s*nvstx_nvidia_shim\s+PROPERTIES\s+OUTPUT_NAME\s+([A-Za-z0-9_]+)\s+VERSION\s+([0-9.]+)\s+SOVERSION\s+([0-9]+)\b",
    )?;
    let c = re.captures(cmake).with_context(|| {
        format!("{SHIM_CMAKE}: no `set_target_properties(nvstx_nvidia_shim PROPERTIES OUTPUT_NAME .. VERSION .. SOVERSION ..)`")
    })?;
    let lib = format!("lib{}", &c[1]);
    Ok(forms(
        &lib,
        &format!("{lib}.so.{}", &c[3]),
        &format!("{lib}.so.{}", &c[2]),
    ))
}

/// Renders the output from the pins text and the shim's CMake text.
///
/// # Errors
/// A malformed pins file, no library, or an unreadable shim target.
pub fn generate_from(pins: &str, cmake: &str) -> Result<Vec<(String, String)>> {
    let mut set = pinned_libs(pins)?;
    set.extend(shim_names(cmake)?);
    let mut b = String::new();
    writeln!(
        b,
        "// The SEAM-10 vendor-pins name set of SEAM-19 §3.28.2 step 7, generated from {SOURCE} and {SHIM_CMAKE}."
    )?;
    writeln!(
        b,
        "// Derivation: every [profile.*.libs] entry of every profile gives its key, the key with `_` replaced by `-` (the"
    )?;
    writeln!(
        b,
        "// artifact-name form), its `soname` and its `file`, except the keys {} (general Linux libraries, owner ruling",
        EXCLUDED_KEYS.join(", ")
    )?;
    writeln!(
        b,
        "// nv-stx, 12 Nov 2026; liburing XO 20 Nov 2026); the shim's CMake target gives `lib<OUTPUT_NAME>`, its name"
    )?;
    writeln!(
        b,
        "// form, `lib<OUTPUT_NAME>.so.<SOVERSION>` and `lib<OUTPUT_NAME>.so.<VERSION>` (no shim artifact name exists yet)."
    )?;
    writeln!(
        b,
        "// Sorted bytewise and deduplicated. Compiled in: never read from a file at run time."
    )?;
    writeln!(
        b,
        "// Declared as `crate::generated::vendor_pins`; read through `crate::verify`."
    )?;
    writeln!(b)?;
    writeln!(
        b,
        "/// The pinned vendor library names ({} entries), sorted, so `binary_search` finds an exact match.",
        set.len()
    )?;
    writeln!(b, "pub(crate) const VENDOR_PINNED_NAMES: &[&str] = &[")?;
    for s in &set {
        writeln!(b, "    \"{s}\",")?;
    }
    writeln!(b, "];")?;
    let h = header_for(NAME, VERSION, SOURCE);
    Ok(vec![(
        format!("{OUT_DIR}/vendor_pins.rs"),
        format!("{h}\n{b}"),
    )])
}

/// Reads the pins and the shim's CMake file from the workspace and renders the output.
///
/// # Errors
/// As [`generate_from`], plus a read failure.
pub fn generate(root: &Path) -> Result<Vec<(String, String)>> {
    generate_from(&read(&root.join(SOURCE))?, &read(&root.join(SHIM_CMAKE))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CMAKE: &str = "set_target_properties(nvstx_nvidia_shim PROPERTIES OUTPUT_NAME nvstx_nvidia_shim VERSION 1.0.0 SOVERSION 1\n  C_VISIBILITY_PRESET hidden)\n";

    fn pins(libs: &str) -> String {
        format!(
            "schema = \"nv-stx.ffi.vendor-pins/1\"\n[profile.a]\ncard = \"x\"\n[profile.a.libs]\n{libs}\
             [profile.b]\nstatus = \"superseded\"\n"
        )
    }

    fn names(out: &[(String, String)]) -> Vec<String> {
        out[0]
            .1
            .lines()
            .filter_map(|l| l.trim().strip_prefix('"')?.strip_suffix("\","))
            .map(str::to_owned)
            .collect()
    }

    /// PRESERVE: each library's four forms and the shim's, sorted and deduplicated, under the @generated header; an
    /// excluded key (libnuma) contributes none of its forms.
    #[test]
    fn renders_sorted_union_of_forms() {
        let p = pins(
            "libdoca_dma = { soname = \"libdoca_dma.so.2\", file = \"libdoca_dma.so.3.5.0098\" }\n\
             libibverbs = { soname = \"libibverbs.so.1\", file = \"libibverbs.so.1.17.64.0\" }\n\
             libnuma = { soname = \"libnuma.so.1\", file = \"libnuma.so.1.0.0\" }\n",
        );
        let out = generate_from(&p, CMAKE).unwrap();
        assert_eq!(
            out[0].0,
            "crates/nv-stx-package/src/generated/vendor_pins.rs"
        );
        assert_eq!(
            out[0].1.lines().next(),
            Some("// @generated by vendor-pins 1; source: native/nvidia-shim/vendor-pins.toml")
        );
        let got = names(&out);
        let want = [
            "libdoca-dma",
            "libdoca_dma",
            "libdoca_dma.so.2",
            "libdoca_dma.so.3.5.0098",
            "libibverbs",
            "libibverbs.so.1",
            "libibverbs.so.1.17.64.0",
            "libnvstx-nvidia-shim",
            "libnvstx_nvidia_shim",
            "libnvstx_nvidia_shim.so.1",
            "libnvstx_nvidia_shim.so.1.0.0",
        ];
        assert_eq!(got, want);
        let mut sorted = got.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(got, sorted);
    }

    /// DENY: a library without a soname, no library at all, and a shim target the generator cannot read each fail.
    #[test]
    fn refuses_malformed_inputs() {
        let ok = pins("libmlx5 = { soname = \"libmlx5.so.1\", file = \"libmlx5.so.1.27.64.0\" }\n");
        assert!(generate_from(&ok, CMAKE).is_ok(), "paired valid input");
        let e = generate_from(
            &pins("libmlx5 = { file = \"libmlx5.so.1.27.64.0\" }\n"),
            CMAKE,
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("no string `soname`"), "{e:#}");
        let e = generate_from(&pins(""), CMAKE).unwrap_err();
        assert!(format!("{e:#}").contains("the set would be empty"), "{e:#}");
        // only excluded keys: nothing joins the set, so it is empty too
        let e = generate_from(
            &pins("libnuma = { soname = \"libnuma.so.1\", file = \"libnuma.so.1.0.0\" }\n"),
            CMAKE,
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("the set would be empty"), "{e:#}");
        let e = generate_from(&ok, "add_library(nvstx_nvidia_shim SHARED x.c)\n").unwrap_err();
        assert!(format!("{e:#}").contains("CMakeLists.txt"), "{e:#}");
        let bad =
            pins("libmlx5 = { soname = \"libmlx5.so.1\\\"\", file = \"libmlx5.so.1.27.64.0\" }\n");
        let e = generate_from(&bad, CMAKE).unwrap_err();
        assert!(format!("{e:#}").contains("printable line"), "{e:#}");
    }

    /// The committed pins and CMake file render; the set holds the RDMA/cuObject/DOCA names and the shim, and none of
    /// the forms of the three excluded general Linux libraries (owner ruling nv-stx, 12 Nov 2026).
    #[test]
    fn workspace_set_holds_the_vendor_names() {
        let got = names(&generate(&crate::root()).unwrap());
        for n in [
            "libdoca_common.so.2",
            "libdoca-common",
            "libcuobjserver.so.2",
            "libibverbs",
            "libibverbs.so.1",
            "librdmacm.so.1",
            "libmlx5.so.1",
            "libucp.so.0",
            "libnvstx_nvidia_shim.so.1",
        ] {
            assert!(got.iter().any(|g| g == n), "{n} missing from {got:?}");
        }
        for g in &got {
            assert!(
                !(g.starts_with("libnuma")
                    || g.starts_with("libnl-")
                    || g.starts_with("libzstd")
                    || g.starts_with("liburing")),
                "{g} is in the set"
            );
        }
        // 61 names less the 9 forms of the three excluded keys (their dashed form is the key itself), plus the
        // 39 distinct forms of the 14 NIXL 1.5.2 pins (S0.9 task 4, XO ruling of 20 Nov 2026 (d); a soname equal to
        // its file name counts once), less the 3 forms of liburing (excluded, XO ruling of 20 Nov 2026 (i))
        assert_eq!(got.len(), 88);
        for n in [
            "libnixl.so",
            "libplugin_UCX.so",
            "libnixl-common",
            "libserdes.so",
            "libstream.so",
        ] {
            assert!(got.iter().any(|g| g == n), "{n} missing from {got:?}");
        }
    }
}
