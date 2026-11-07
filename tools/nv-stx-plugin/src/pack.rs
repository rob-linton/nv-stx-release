//! `pack --dir <project> --target <t>` without `--build-only` (WP-D1-06 task 4 slice 3): the author manifest
//! (slice 1), the build (slice 2b), then one unsigned development `.nvx` in SEAM-16 §3.5's payload layout, written only
//! after the development-mode self-verify passes (`main::write_package`).
//!
//! The self-verify runs SEAM-19 steps 2-14 in development mode, with SEAM-16 V8-V12 at step 8 under node authority and
//! the interim node ceilings (the capability registry and SEAM-16 §3.30's sandbox maxima, `Ceilings::interim_node`;
//! `main::write_package`). A package any check refuses is never written.

use crate::build::{BuildArgs, parse_build, run_build};
use crate::failure::Failure;
use nv_stx_package::ArtifactManifest;
use nv_stx_package::assemble::{
    AssembleError, CONFIGLESS_SCHEMA, DevPackOptions, DevPackage, DistInputs,
    configless_release_descriptor, dev_package_from_dist,
};
use nv_stx_package::digest::hex;
use nv_stx_package::manifest::FileMode;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// SEAM-16 §3.5 payload paths (D1-D3 owner rulings of 2 Nov 2026).
pub(crate) const DESCRIPTOR_PATH: &str = "config/descriptor.json";
pub(crate) const RECORD_PATH: &str = "provenance/build-record.v1.json";
/// The one scope a configless bucket plugin supports (SEAM-17 `ConfigScope`, snake_case wire value, D1).
pub(crate) const SCOPE: &str = "bucket_binding";

/// Rulings this slice applies that the seam text does not carry yet; listed in the output beside slice 1's.
pub(crate) const PROVISIONAL: [&str; 4] = [
    "D1 packed ReleaseDescriptor spelling, snake_case ConfigScope, schema_digest over JCS(sorted scopes): owner \
     ruling 2 Nov 2026 (nv-stx), SEAM-17 §3.16.2 text pending",
    "D2 config.schema_sha256 = the descriptor's schema_digest bytes (equality checked by SEAM-16 V9 at step 8): \
     owner ruling 2 Nov 2026 (nv-stx), SEAM-19 0.19 §3.14 text pending",
    "D3 provenance/build-record.v1.json and unsafe-inventory.json carried by extension.unsafe_inventory: owner \
     ruling 2 Nov 2026 (nv-stx6)",
    "D4 abi.worker_rpc = sdk-abi major + \".0\" (the manifest's abi_version is major.minor; sdk-abi holds a major): \
     owner ruling 2 Nov 2026 (nv-stx6), SEAM-16 0.11 §3.4.2 abi row pending",
];

/// The package half of the `pack --dir` flags (the `pack --dist` resource flags, same meanings).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PackOpts {
    pub(crate) kernel_min: String,
    pub(crate) memory_bytes: u64,
    pub(crate) cpu_milli: u64,
    pub(crate) security_version: u32,
    pub(crate) license: String,
    pub(crate) out: Option<PathBuf>,
    pub(crate) force: bool,
}

/// Parses `pack --dir …`: the build flags (build.rs) plus, without `--build-only`, the package flags.
pub(crate) fn parse_pack(args: &[String]) -> Result<(BuildArgs, Option<PackOpts>), String> {
    let mut rest = Vec::new();
    let mut m = std::collections::BTreeMap::new();
    let mut force = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--force" => force = true,
            flag @ ("--kernel-min" | "--memory-bytes" | "--cpu-milli" | "--security-version"
            | "--license" | "--out") => {
                let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
                if m.insert(flag, v.clone()).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            _ => rest.push(a.clone()),
        }
    }
    let build = parse_build(&rest)?;
    if build.build_only {
        if force || !m.is_empty() {
            return Err("--build-only writes no package: --kernel-min, --memory-bytes, --cpu-milli, \
                        --security-version, --license, --out and --force belong to the full pack form"
                .to_owned());
        }
        return Ok((build, None));
    }
    let req = |k: &str| m.get(k).cloned().ok_or_else(|| format!("{k} is required"));
    let num = |k: &str| -> Result<u64, String> {
        req(k)?
            .parse::<u64>()
            .map_err(|_| format!("{k} must be a non-negative integer"))
    };
    let kernel_min = req("--kernel-min")?;
    if !crate::kernel_ok(&kernel_min) {
        return Err("--kernel-min must be major.minor, e.g. 6.8".into());
    }
    let security_version = match m.get("--security-version") {
        Some(s) => s
            .parse::<u32>()
            .map_err(|_| "--security-version must be a u32".to_string())?,
        None => 0,
    };
    let opts = PackOpts {
        kernel_min,
        memory_bytes: num("--memory-bytes")?,
        cpu_milli: num("--cpu-milli")?,
        security_version,
        license: m
            .get("--license")
            .cloned()
            .unwrap_or_else(|| "LicenseRef-nv-stx-development".into()),
        out: m.get("--out").map(PathBuf::from),
        force,
    };
    Ok((build, Some(opts)))
}

/// The packed configless `ReleaseDescriptor` (SEAM-17 §3.16.2 packed form, D1) and its 32-byte schema digest.
pub(crate) fn descriptor(package: &str) -> Result<(Vec<u8>, [u8; 32]), Failure> {
    // Q5 packed form (SEAM-17 §3.16.2): never carries release_id or artifact_digest; the installer fills them
    configless_release_descriptor(package, SCOPE)
        .map_err(|e| Failure::internal(format!("configless descriptor: {e}")))
}

fn schema_path() -> String {
    format!("config/schemas/{SCOPE}.schema.json")
}

/// Builds the unsigned plugin package from one dist output and slice 1's `extension`/`privileges` (pure; no I/O).
pub(crate) fn assemble_plugin(
    d: &DistInputs<'_>,
    checked: &Value,
    sdk_abi: &str,
    o: &PackOpts,
) -> Result<DevPackage, Failure> {
    // SEAM-16 INV-EXT-10: (V10, D3) a plugin carries no unsafe or native code, so the build's inventory must be empty
    // and the crate must forbid unsafe; anything else is an unsafe exception tenant authority cannot admit
    let inv: Value = serde_json::from_slice(d.unsafe_inventory)
        .map_err(|e| Failure::invalid(format!("unsafe-inventory.json: {e}")))?;
    let empty = |k: &str| {
        inv.get(k)
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
    };
    if !(empty("first_party_unsafe") && empty("third_party_native")) {
        return Err(Failure::invalid(
            "the build's unsafe/FFI inventory is not empty: a plugin with unsafe or native code is an unsafe \
             exception and is not packaged (SEAM-16 INV-EXT-10, V10)",
        ));
    }
    let ext = checked
        .get("extension")
        .cloned()
        .ok_or_else(|| Failure::internal("check output has no extension"))?;
    if ext["unsafe_inventory"]["forbid_unsafe"] != json!(true) {
        return Err(Failure::invalid(
            "the crate root does not #![forbid(unsafe_code)]: a plugin is never an unsafe exception (SEAM-16 \
             INV-EXT-11, V10)",
        ));
    }
    let entry = format!("bin/{}", d.artifact);
    // P6: `hosting.entry` is the file name of the author's `entry`; it must name the binary the build produced
    let declared = ext["hosting"]["entry"].as_str();
    if declared != Some(d.artifact) {
        return Err(Failure::invalid(format!(
            "the author manifest's entry {declared:?} is not the built binary {entry}"
        )));
    }
    // the record binding, dirty-tree, example-record and development-only rules stay in one place
    let opts = DevPackOptions {
        artifact_kind: "plugin".into(),
        // §3.4.2 (SEAM-16): bucket-plugin = (plugin, processing-worker); V10 in the self-verify proves the pair
        execution_class: "processing-worker".into(),
        entry_kind: "worker".into(),
        kernel_min: o.kernel_min.clone(),
        memory_bytes: o.memory_bytes,
        cpu_milli: o.cpu_milli,
        security_version: o.security_version,
        license_spdx: o.license.clone(),
        force_development_only: false,
    };
    let core = dev_package_from_dist(d, &opts).map_err(|e| match e {
        AssembleError::Manifest(m) => Failure::internal(format!("manifest: {m}")),
        other => Failure::invalid(other.to_string()),
    })?;
    // §3.16.2 packed form: a present package_id must equal the manifest's name, which V9 checks
    let (desc, digest) = descriptor(&core.manifest.name)?;
    let sbom_path = format!("sbom/{}.cdx.json", d.artifact);
    let mut m = serde_json::to_value(&core.manifest)
        .map_err(|e| Failure::internal(format!("manifest: {e}")))?;
    // D4 (nv-stx6 ruling, 2 Nov 2026): the manifest's abi_version is major.minor and sdk-abi a bare major (slice 1 admits only "1")
    m["abi"] = json!({"worker_rpc": worker_rpc_abi(sdk_abi)});
    // D2: the manifest pins the same 32 bytes the descriptor names, as bare lowercase hex
    m["config"] = json!({"descriptor_path": DESCRIPTOR_PATH, "schema_sha256": hex(&digest)});
    m["sbom"]["path"] = json!(sbom_path);
    m["build"]["records"] = json!([{"entrypoint": d.artifact, "path": RECORD_PATH}]);
    m["extension"] = ext;
    m["privileges"] = checked
        .get("privileges")
        .cloned()
        .ok_or_else(|| Failure::internal("check output has no privileges"))?;
    let manifest: ArtifactManifest = serde_json::from_value(m)
        .map_err(|e| Failure::internal(format!("plugin manifest: {e}")))?;
    let files = vec![
        (entry, FileMode::Executable, d.binary.to_vec()),
        (DESCRIPTOR_PATH.into(), FileMode::ReadOnly, desc),
        (
            schema_path(),
            FileMode::ReadOnly,
            CONFIGLESS_SCHEMA.to_vec(),
        ),
        (sbom_path, FileMode::ReadOnly, d.sbom.to_vec()),
        (
            RECORD_PATH.into(),
            FileMode::ReadOnly,
            d.build_record.to_vec(),
        ),
    ];
    Ok(DevPackage {
        manifest,
        files,
        development_only: core.development_only,
    })
}

fn read(dir: &Path, f: &str) -> Result<Vec<u8>, Failure> {
    let p = dir.join(f);
    std::fs::read(&p).map_err(|e| Failure::io(&p, &e))
}

/// SEAM-16 §3.4.2 (D4): `abi.worker_rpc` is the author's `sdk-abi` major plus `".0"`. `check` admits only the one
/// `nvwk` version, and the tests hold both to `nv-stx-extension-api::nvwk`, the version the node's agent stages
/// against (ruling R2).
fn worker_rpc_abi(sdk_abi: &str) -> String {
    format!("{sdk_abi}.0")
}

fn sdk_abi(text: &str) -> Result<String, Failure> {
    let v: toml::Value =
        toml::from_str(text).map_err(|e| Failure::invalid(format!("nv-stx-plugin.toml: {e}")))?;
    v.get("package")
        .and_then(|p| p.get("sdk-abi"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Failure::invalid("nv-stx-plugin.toml: [package] sdk-abi is missing"))
}

/// Runs the full `pack --dir` form: check, build, assemble, self-verify, write.
pub(crate) fn run_pack(b: &BuildArgs, o: &PackOpts) -> Result<Value, Failure> {
    crate::build::check_target(&b.target)?; // Q6, before anything is read or built
    let dir = std::fs::canonicalize(&b.dir).map_err(|e| Failure::io(&b.dir, &e))?;
    let (name, _) = crate::build::identity(&dir)?; // Q4
    let text = String::from_utf8(read(&dir, "nv-stx-plugin.toml")?)
        .map_err(|_| Failure::invalid("nv-stx-plugin.toml is not UTF-8"))?;
    let main_rs = String::from_utf8(read(&dir, "src/main.rs")?)
        .map_err(|_| Failure::invalid("src/main.rs is not UTF-8"))?;
    // slice 1 first: every author-manifest failure stops before a build starts
    let checked = crate::check::check_text(&text, crate::check::root_forbids_unsafe(&main_rs))?;
    let abi = sdk_abi(&text)?;
    let built = run_build(b)?;
    let dist = PathBuf::from(
        built["dist"]
            .as_str()
            .ok_or_else(|| Failure::internal("build summary has no dist"))?,
    );
    let (binary, record, sbom, inventory) = (
        read(&dist, &name)?,
        read(&dist, "build-record.v1.json")?,
        read(&dist, "sbom.cdx.json")?,
        read(&dist, "unsafe-inventory.json")?,
    );
    let inputs = DistInputs {
        artifact: &name,
        binary: &binary,
        build_record: &record,
        sbom: &sbom,
        unsafe_inventory: &inventory,
    };
    let pkg = assemble_plugin(&inputs, &checked, &abi, o)?;
    let out = o
        .out
        .clone()
        .unwrap_or_else(|| dist.with_file_name(format!("{name}.nvx")));
    let (_, mut summary) = crate::write_package(pkg, out, o.force)?;
    let mut prov: Vec<Value> = checked["provisional"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    prov.extend(PROVISIONAL.iter().map(|p| json!(p)));
    summary["provisional"] = json!(prov);
    summary["build"] = built;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_errors::ErrorKind;
    use nv_stx_package::extension::{check_class_consistency, check_error_declarations};
    use nv_stx_package::{
        ArtifactWriter, Ceilings, DepCode, InstallAuthority, WriterFile, sha256, verify_slice,
    };

    const REV: &str = "0123456789abcdef0123456789abcdef01234567";

    /// The `abi.worker_rpc` pack writes for the one `sdk-abi` check admits is the platform release's `nvwk` version
    /// (`nv-stx-extension-api::nvwk`, the value the node's agent stages against; ruling R2).
    #[test]
    fn worker_rpc_is_the_one_nvwk_version() {
        use nv_stx_extension_api::nvwk;
        assert_eq!(
            worker_rpc_abi(&nvwk::RPC_VERSION.to_string()),
            nvwk::MANIFEST_ABI_VERSION
        );
        assert_eq!(nvwk::MANIFEST_ABI_KEY, "worker_rpc");
    }

    fn elf() -> Vec<u8> {
        // a minimal AArch64 ELF header (as tests/exit_codes.rs and crates/nv-stx-package/tests/dev_pack.rs)
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 2;
        h[5] = 1;
        h[6] = 1;
        h[16..18].copy_from_slice(&2u16.to_le_bytes());
        h[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        h.extend_from_slice(b"slice 3 test worker\n");
        h
    }

    fn record(name: &str, bin: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schema": "nv-stx.workspace.build-record.v1", "artifact": name, "package": name,
            "version": "0.1.0", "artifact_class": "card", "profile": "release",
            "target": "aarch64-unknown-linux-gnu", "cpu_baseline": "neon", "features": [],
            "source": {"revision": REV, "dirty": false, "tree_sha256": "11".repeat(32)},
            "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
            "toolchain": {"rustc": "rustc 1.98.1 (48a229cea 2026-09-01)", "cargo": "cargo 1.98.1",
                          "host": "aarch64-unknown-linux-gnu", "linker": "cc"},
            "builder": {"image": "test", "network": "offline", "kind": "native-aarch64"}, "native_sdk": null,
            "binary": {"sha256": hex(&sha256(bin)), "size_bytes": bin.len(),
                       "build_id": "44".repeat(20), "elf_machine": "AArch64", "glibc_max": "GLIBC_2.34",
                       "needed": ["libc.so.6", "libgcc_s.so.1"]},
            "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
            "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)},
            "checks": {"elf": "pass"}
        }))
        .unwrap()
    }

    const EMPTY_INV: &[u8] = br#"{"artifact":"demo","first_party_unsafe":[],"third_party_native":[],"third_party_vendored":[]}"#;

    fn opts() -> PackOpts {
        PackOpts {
            kernel_min: "6.8".into(),
            memory_bytes: 67_108_864,
            cpu_milli: 100,
            security_version: 0,
            license: "LicenseRef-nv-stx-development".into(),
            out: None,
            force: false,
        }
    }

    fn checked(name: &str) -> Value {
        let files = crate::scaffold::render(name, "rust-multi-hook", None).unwrap();
        let toml = files
            .iter()
            .find(|(p, _)| p.to_str() == Some("nv-stx-plugin.toml"))
            .unwrap();
        crate::check::check_text(std::str::from_utf8(&toml.1).unwrap(), true).unwrap()
    }

    fn assemble(
        name: &str,
        bin: &[u8],
        rec: &[u8],
        inv: &[u8],
        c: &Value,
    ) -> Result<DevPackage, Failure> {
        let d = DistInputs {
            artifact: name,
            binary: bin,
            build_record: rec,
            sbom: b"{\"bomFormat\":\"CycloneDX\"}",
            unsafe_inventory: inv,
        };
        assemble_plugin(&d, c, "1", &opts())
    }

    fn bytes_of(pkg: DevPackage) -> (Vec<u8>, nv_stx_package::ArtifactDigest, ArtifactManifest) {
        let files: Vec<WriterFile<'_>> = pkg
            .files
            .iter()
            .map(|(p, mode, b)| WriterFile {
                path: p.clone(),
                mode: *mode,
                source: b,
            })
            .collect();
        let w =
            ArtifactWriter::new(pkg.manifest.clone(), files).expect("writer accepts the layout");
        let mut out = Vec::new();
        w.write_to(&mut out, &[]).unwrap();
        (out, w.artifact_digest(), w.manifest().clone())
    }

    /// The self-verify's policy (main::write_package): development mode, node authority, the interim node ceilings.
    fn verify(
        bytes: &[u8],
        digest: nv_stx_package::ArtifactDigest,
        m: &ArtifactManifest,
    ) -> Result<(), DepCode> {
        verify_as(bytes, digest, m, InstallAuthority::Node)
    }

    fn verify_as(
        bytes: &[u8],
        digest: nv_stx_package::ArtifactDigest,
        m: &ArtifactManifest,
        install_authority: InstallAuthority,
    ) -> Result<(), DepCode> {
        let pf = crate::declared_platform(m);
        let mut ceilings = Ceilings::interim_node().unwrap();
        ceilings.tenant = Some(ceilings.node.clone());
        let policy = nv_stx_package::VerificationPolicy {
            mode: nv_stx_package::AdmissionMode::Development {
                epoch: std::num::NonZeroU64::MIN,
            },
            trust: None,
            platform: &pf,
            abi_basis: nv_stx_package::AbiBasis::InstalledHost,
            staging_budget_bytes: u64::MAX,
            expected_digest: Some(digest),
            now_unix_s: None,
            install_authority,
            ceilings: Some(&ceilings),
        };
        match verify_slice(bytes, &policy) {
            Ok(_) => Ok(()),
            Err(e) => Err(e.rejection().expect("a refusal, not a harness error").code),
        }
    }

    #[test]
    fn assembles_the_section_3_5_layout() {
        let bin = elf();
        let c = checked("demo");
        let pkg = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c).unwrap();
        let paths: Vec<(&str, FileMode)> =
            pkg.files.iter().map(|(p, m, _)| (p.as_str(), *m)).collect();
        assert_eq!(
            paths,
            vec![
                ("bin/demo", FileMode::Executable),
                ("config/descriptor.json", FileMode::ReadOnly),
                (
                    "config/schemas/bucket_binding.schema.json",
                    FileMode::ReadOnly
                ),
                ("sbom/demo.cdx.json", FileMode::ReadOnly),
                ("provenance/build-record.v1.json", FileMode::ReadOnly),
            ]
        );
        assert!(pkg.files.iter().all(|(p, _, _)| !p.starts_with("share/")));
        let m = &pkg.manifest;
        let ext = m.extension.as_ref().unwrap();
        check_class_consistency(m.artifact_kind, m.execution_class, &m.privileges, Some(ext))
            .unwrap();
        check_error_declarations(ext).unwrap();
        assert_eq!(Value::Object(m.privileges.clone()), c["privileges"]);
        assert_eq!(m.abi.worker_rpc.as_deref(), Some("1.0"));
        assert_eq!(m.build.records[0].path, RECORD_PATH);
        assert_eq!(m.sbom.path, "sbom/demo.cdx.json");
        // M2: the writer's cross-references hold for the rewritten manifest and the file vector together
        bytes_of(pkg);
    }

    #[test]
    fn self_verify_admits_the_package_and_refuses_each_defect() {
        let bin = elf();
        let c = checked("demo");
        let pkg = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c).unwrap();
        let (bytes, digest, m) = bytes_of(pkg);
        // steps 2-14 pass, with every step-8 check (V8, V9, V10, V11, V12) under node authority
        assert_eq!(verify(&bytes, digest, &m), Ok(()));
        // a configless bucket plugin without privileged code is admissible under a tenant ceiling equal to the node's
        assert_eq!(
            verify_as(&bytes, digest, &m, InstallAuthority::Tenant),
            Ok(())
        );
        // falsification 1: a privileges value other than the projection is V10's refusal
        let mut bad = c.clone();
        bad["privileges"]["unsafe_exception"] = json!(true);
        let pkg = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &bad).unwrap();
        let (bytes, digest, m) = bytes_of(pkg);
        assert_eq!(verify(&bytes, digest, &m), Err(DepCode::ExtPackageRejected));
        // falsification 2: a file whose bytes differ from its files[] digest is refused at step 4
        let pkg = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c).unwrap();
        let (mut bytes, digest, m) = bytes_of(pkg);
        let at = bytes
            .windows(b"slice 3 test worker".len())
            .position(|w| w == b"slice 3 test worker")
            .unwrap();
        bytes[at] ^= 0x20;
        assert_eq!(
            verify(&bytes, digest, &m),
            Err(DepCode::ArtifactDigestMismatch)
        );
    }

    /// The accepting case end to end through `pack`'s writer: the scaffolded `dev0-noop`, publisher `dev-local`,
    /// assembled from its dist output, self-verified (`main::write_package`: steps 2-14, V8-V12 at step 8 under node
    /// authority and the interim node ceilings) and written; the written bytes verify again.
    #[test]
    fn dev0_noop_packs_with_publisher_dev_local() {
        let bin = elf();
        let c = checked("dev0-noop");
        let pkg = assemble("dev0-noop", &bin, &record("dev0-noop", &bin), EMPTY_INV, &c).unwrap();
        assert_eq!(
            pkg.manifest.publisher.id,
            nv_stx_package::assemble::DEV_PUBLISHER
        );
        assert_eq!(pkg.manifest.publisher.id, "dev-local"); // the literal, independent of the constant
        let manifest = pkg.manifest.clone();
        let dir = std::env::temp_dir().join(format!("nvstx-dev0-noop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("dev0-noop.nvx");
        let (path, summary) = crate::write_package(pkg, out.clone(), false)
            .unwrap_or_else(|e| panic!("pack refused dev0-noop: {e}"));
        assert_eq!(path, out);
        assert_eq!(summary["publisher"], "dev-local");
        assert_eq!(summary["name"], "dev0-noop");
        assert_eq!(summary["signature_status"], "not_required_development");
        let bytes = std::fs::read(&out).unwrap();
        let digest: nv_stx_package::ArtifactDigest = summary["artifact_digest"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        // the written bytes verify again under the self-verify's policy
        let m = manifest; // declared_platform reads only target and abi, which the writer keeps
        assert_eq!(verify(&bytes, digest, &m), Ok(()));
        // DENY on the same bytes: without ceilings step 8 refuses (fail closed), with V11's subcode
        let pf = crate::declared_platform(&m);
        let none = nv_stx_package::VerificationPolicy {
            mode: nv_stx_package::AdmissionMode::Development {
                epoch: std::num::NonZeroU64::MIN,
            },
            trust: None,
            platform: &pf,
            abi_basis: nv_stx_package::AbiBasis::InstalledHost,
            staging_budget_bytes: u64::MAX,
            expected_digest: Some(digest),
            now_unix_s: None,
            install_authority: InstallAuthority::Node,
            ceilings: None,
        };
        let e = verify_slice(&bytes, &none).err().unwrap();
        let r = e.rejection().unwrap();
        assert_eq!(r.code, DepCode::ExtPackageRejected);
        assert!(r.detail.starts_with("capability_ceiling: "), "{}", r.detail);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn descriptor_is_the_packed_form() {
        let (bytes, digest) = descriptor("demo").unwrap();
        let d: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(d.get("release_id").is_none() && d.get("artifact_digest").is_none());
        assert_eq!(d["package_id"], "demo");
        assert_eq!(d["configless"], true);
        assert_eq!(
            d["scopes"],
            json!([{"scope": "bucket_binding", "schema": {"additionalProperties": false, "type": "object"}}])
        );
        // the digest is over JCS(scopes), recomputed here from the literal canonical text (an independent spelling)
        let canon = br#"[{"schema":{"additionalProperties":false,"type":"object"},"scope":"bucket_binding"}]"#;
        assert_eq!(digest, sha256(canon));
        assert_eq!(d["schema_digest"], format!("sha256:{}", hex(&digest)));
        // D2: the manifest pins the same bytes, bare hex
        let bin = elf();
        let pkg = assemble(
            "demo",
            &bin,
            &record("demo", &bin),
            EMPTY_INV,
            &checked("demo"),
        )
        .unwrap();
        assert_eq!(pkg.manifest.config.descriptor_path, DESCRIPTOR_PATH);
        assert_eq!(pkg.manifest.config.schema_sha256, hex(&digest));
        let packed = pkg
            .files
            .iter()
            .find(|(p, _, _)| p == DESCRIPTOR_PATH)
            .unwrap();
        assert_eq!(packed.2, bytes);
    }

    #[test]
    fn a_record_for_another_binary_is_refused() {
        let bin = elf();
        let c = checked("demo");
        let mut other = bin.clone();
        other.push(0);
        let e = assemble("demo", &bin, &record("demo", &other), EMPTY_INV, &c)
            .err()
            .expect("a record for another binary is refused");
        assert_eq!(e.kind, ErrorKind::ValidationFailed, "{e}");
        assert!(e.to_string().contains("binary.sha256"), "{e}");
        // and an inventory that lists unsafe code is never packaged (D3, V10)
        // a serde_json value, not a byte raw string: xtask check-unsafe does not strip `br#"…"#` literals
        let inv = serde_json::to_vec(&json!({"artifact": "demo",
            "first_party_unsafe": [{"crate": "demo", "policy": "unsafe-allowed"}],
            "third_party_native": [], "third_party_vendored": []}))
        .unwrap();
        assert!(assemble("demo", &bin, &record("demo", &bin), &inv, &c).is_err());
        let mut no_forbid = c.clone();
        no_forbid["extension"]["unsafe_inventory"]["forbid_unsafe"] = json!(false);
        assert!(assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &no_forbid).is_err());
    }

    #[test]
    fn package_flags_belong_to_the_full_form() {
        let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let base = ["--dir", "/p", "--target", crate::build::PLUGIN_TARGET];
        let e = parse_pack(&v(
            &[&base[..], &["--build-only", "--out", "/x.nvx"]].concat()
        ))
        .unwrap_err();
        assert!(e.contains("--build-only writes no package"), "{e}");
        assert!(parse_pack(&v(&base)).unwrap_err().contains("--kernel-min"));
        let full = [
            &base[..],
            &[
                "--kernel-min",
                "6.8",
                "--memory-bytes",
                "1",
                "--cpu-milli",
                "2",
                "--force",
            ],
        ]
        .concat();
        let (b, o) = parse_pack(&v(&full)).unwrap();
        assert!(!b.build_only);
        let o = o.unwrap();
        assert!(o.force && o.memory_bytes == 1 && o.cpu_milli == 2 && o.out.is_none());
        let (b, o) = parse_pack(&v(&[&base[..], &["--build-only"]].concat())).unwrap();
        assert!(b.build_only && o.is_none());
    }
}
