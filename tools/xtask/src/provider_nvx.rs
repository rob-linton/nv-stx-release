//! `cargo xtask package-provider --nvx`: the unsigned provider `.nvx` of one `nv-stx-provider@<instance>` release and
//! its signing request (S1.7; SEAM-19 §3.14, SEAM-16 §3.4.2), plus `cargo xtask verify-nvx`, the production verifier
//! over a signed `.nvx` on the operator's workstation (lane evidence).
//!
//! - **Input.** One `cargo xtask dist -p <provider>` output directory (`--dist DIR`): the binary,
//!   `build-record.v1.json`, `sbom.cdx.json` and `unsafe-inventory.json`. Nothing is compiled here, so
//!   `nv-stx-build::pipeline` stays the one build path (SEAM-01 INV-WS-56). The record must be a clean, non-development
//!   `card` release build of exactly the instance's binary, binding the binary, SBOM and inventory by SHA-256.
//! - **The instance.** [`INSTANCES`] names the provider by its `[package.metadata.nv-stx] cp` key; the package must be
//!   `link-mode = "process"` with exactly one `[[bin]]`, which is the release's one entrypoint.
//! - **The manifest.** SEAM-19's core from the record and the caller's flags, the configless packed `ReleaseDescriptor`
//!   at scope `system` (SEAM-19 §3.14 `config`, V9), and SEAM-16's `extension` object from [`extension`], the one place
//!   that decides it. `privileges` is [`privileges_projection`] of that object, the function V10 compares against.
//! - **The output.** The `.nvx` and `signing-request.json` through `core_nvx::write_unsigned`, the request writer of
//!   `package-core --nvx`, so `tools/signing/nvx-sign.py` signs it unchanged. Nothing here signs.
//!
//! The SEAM-16 owner's rulings this follows (nv-stx6, 10 November 2026): `provides: []` in v1, and no HELLO check may
//! rely on it; cp-023 `management-handler`, cp-020 `general`; `properties` all `false`; `abi: {}` (`nvpv/1` ABI 1 is a
//! HELLO fact); `ffi[].reason` generated plain text naming only the crate and version. `unsafe_crates: []` is honest
//! only while dist does not inventory third-party unsafe crates.

use crate::core_nvx::{Identities, NvxOpts, PackFile};
use crate::package_core::{DistOutput, read_dist};
use crate::util::{Findings, sha256_hex};
use crate::workspace::Workspace;
use anyhow::{Context, Result, bail};
use nv_stx_build::deb;
use nv_stx_build::elf::NEEDED_ALLOW;
use nv_stx_build::record::{ArtifactKind, build_record_errors};
use nv_stx_package::assemble::{
    CONFIGLESS_SCHEMA, configless_release_descriptor, is_development_only,
};
use nv_stx_package::digest::hex;
use nv_stx_package::extension::ceilings::class_name;
use nv_stx_package::extension::manifest::{
    CapabilityRequest, CompatibleProfiles, ExtensionClass, ExtensionManifest, FfiDecl, Hosting,
    HostingModeKind, ProcessingProperties, ProductServiceKind, TICK_CAPABILITIES, UnsafeInventory,
};
use nv_stx_package::extension::privileges_projection;
use nv_stx_package::manifest::FileMode;
use nv_stx_package::{
    AbiBasis, AdmissionMode, ArtifactDigest, ArtifactManifest, Ceilings, DeploymentProfile,
    InstallAuthority, PlatformFacts, TrustPolicy, VerificationPolicy, verify_slice,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// (S4.20 P1b-3b2) cp-023's `tick_s`: the host ticks its intake every 30 s (SEAM-16 nv-stx6's (1)d: 5..=3600).
pub const CP023_TICK_S: u32 = 30;

/// How an [`Instance`] names its provider crate (nv-stx3's rule, S4.7): a crate with a `[package.metadata.nv-stx] cp`
/// key is matched only by a [`Selector::Cp`] row with that value; a crate without one only by a [`Selector::Package`]
/// row naming its exact Cargo package name. A provider that is not a CP-numbered component never gets an invented
/// `cp` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selector {
    /// The crate's `cp` value.
    Cp(&'static str),
    /// The Cargo package name of a crate with no `cp` key.
    Package(&'static str),
}

impl Selector {
    /// Whether this row selects `p` (the rule above).
    pub fn selects(self, p: &crate::workspace::Pkg) -> bool {
        match (self, p.meta_str("cp")) {
            (Selector::Cp(want), Some(cp)) => cp == want,
            (Selector::Package(want), None) => p.name == want,
            _ => false,
        }
    }
}

/// One provider instance this command packages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instance {
    /// The `nv-stx-provider@<name>` instance (SEAM-19 §3.2).
    pub name: &'static str,
    /// The provider crate ([`Selector`]).
    pub select: Selector,
    /// `extension.product_service_kind` (SEAM-16 §3.2; nv-stx6's rulings 2 and 3).
    pub kind: ProductServiceKind,
    /// The release's `sysusers.d` fragment (`packaging/providers/<name>/sysusers.d/nv-stx-provider.conf`), packed at
    /// [`SYSUSERS_PATH`]: the instance's SEAM-19 §3.2 account, which `nv-stx-helper` creates at InstallRelease
    /// (§3.4: every account beyond the core's comes with the release that uses it). `None`: the helper starts no
    /// unit of this instance, so it has no account to create.
    pub sysusers: Option<&'static [u8]>,
}

/// The providers `package-provider` packages, as `nv_stx_config::bootstrap::HOSTABLE_PROVIDERS` names them. cp-023's
/// one family is `nv-stx.mgmt-handler.v1`, so it is a management handler; cp-020's primary family is
/// `nv-stx.telemetry.v1` (it serves the management family only on its second socket), so it is `general`.
/// authn-reference (S4.7) serves `nv-stx.authn.v1`, SEAM-14's reference `AuthenticationProvider` (nv-stx6's ruling 3,
/// 10 November 2026); it is not a CP-numbered component, so it is selected by its package name. cp-006 (S4.22)
/// serves `nv-stx.telemetry-export.v1` to nv-stx-agent, so it is `general`; its release brings its account. The two
/// NVIDIA integration adapters (S4.28 R2b; SEAM-26 §3.14, no CP number) are `integration-adapter`s selected by package
/// name, each release carrying its own account's fragment.
pub const INSTANCES: [Instance; 6] = [
    Instance {
        name: "cp-023",
        select: Selector::Cp("CP-023"),
        kind: ProductServiceKind::ManagementHandler,
        sysusers: Some(include_bytes!(
            "../../../packaging/providers/cp-023/sysusers.d/nv-stx-provider.conf"
        )),
    },
    Instance {
        name: "cp-020",
        select: Selector::Cp("CP-020"),
        kind: ProductServiceKind::General,
        // none: an installed older helper refuses a fragment for cp-020, and the release must install under any
        // helper; the new helper creates nvstx-cp020 itself at cp-020's Start
        sysusers: None,
    },
    Instance {
        name: "authn-reference",
        select: Selector::Package("nv-stx-authn-reference"),
        kind: ProductServiceKind::AuthenticationProvider,
        sysusers: Some(include_bytes!(
            "../../../packaging/providers/authn-reference/sysusers.d/nv-stx-provider.conf"
        )),
    },
    Instance {
        name: "cp-006",
        select: Selector::Cp("CP-006"),
        kind: ProductServiceKind::General,
        sysusers: Some(include_bytes!(
            "../../../packaging/providers/cp-006/sysusers.d/nv-stx-provider.conf"
        )),
    },
    Instance {
        name: "nvi-06-dts",
        select: Selector::Package("nv-stx-nvi-06-dts"),
        kind: ProductServiceKind::IntegrationAdapter,
        sysusers: Some(include_bytes!(
            "../../../packaging/providers/nvi-06-dts/sysusers.d/nv-stx-provider.conf"
        )),
    },
    Instance {
        name: "nvi-11-bmc",
        // the adapter crate keeps its package name; its one [[bin]] is the neutral entrypoint (S4.28 R2)
        select: Selector::Package(NVI11_PACKAGE),
        kind: ProductServiceKind::IntegrationAdapter,
        sysusers: Some(include_bytes!(
            "../../../packaging/providers/nvi-11-bmc/sysusers.d/nv-stx-provider.conf"
        )),
    },
];

/// The BMC inventory adapter's Cargo package (its name keeps the vendor protocol; only the hosting names are neutral).
const NVI11_PACKAGE: &str = "nv-stx-nvi-11-redfish";

/// Package paths (SEAM-16 §3.5 payload layout, as `nv-stx-plugin pack` writes them).
pub const DESCRIPTOR_PATH: &str = "config/descriptor.json";
/// The one configuration scope of a provider's system installation (SEAM-17 `ConfigScope`, snake_case).
pub const SCOPE: &str = "system";
/// The build record inside the package.
pub const RECORD_PATH: &str = "provenance/build-record.v1.json";
/// The build's unsafe/FFI inventory inside the package (the source of `extension.unsafe_inventory`, D3).
pub const INVENTORY_PATH: &str = "provenance/unsafe-inventory.json";
/// The release's `sysusers.d` fragment inside the package, a `data/**` file (SEAM-16 §3.5): the path
/// `nv-stx-helper` reads (`nv_stx_config::core_layout::RELEASE_SYSUSERS`, which xtask may not link, SEAM-01
/// INV-WS-56; a test holds the two equal).
pub const SYSUSERS_PATH: &str = "data/sysusers.d/nv-stx-provider.conf";
/// Largest `ffi[].reason` (the V12 plain-text bound SEAM-16 §3.4.2 sets for author text).
pub const MAX_REASON_BYTES: usize = 256;

/// The core `execution_class` of a product service of `kind` (SEAM-16 §3.4.2's table, which V10's class check
/// enforces): `auth-provider` for an authentication provider, `integration-adapter` for an adapter, else
/// `product-service-provider`.
pub fn execution_class(kind: ProductServiceKind) -> &'static str {
    match kind {
        ProductServiceKind::AuthenticationProvider => "auth-provider",
        ProductServiceKind::IntegrationAdapter => "integration-adapter",
        ProductServiceKind::General | ProductServiceKind::ManagementHandler => {
            "product-service-provider"
        }
    }
}

/// The instance named `name`, if [`INSTANCES`] lists it.
pub fn instance(name: &str) -> Option<&'static Instance> {
    INSTANCES.iter().find(|i| i.name == name)
}

/// `(package, binary)` of `inst`: the one workspace package its [`Selector`] selects, a `link-mode = "process"`
/// provider with exactly one `[[bin]]`, selected by no other [`INSTANCES`] row.
pub fn resolve(ws: &Workspace, inst: &Instance) -> Result<(String, String)> {
    resolve_in(ws, &INSTANCES, inst)
}

/// [`resolve`] against the instance table `rows` (a test seam for the table's own refusals).
pub fn resolve_in(ws: &Workspace, rows: &[Instance], inst: &Instance) -> Result<(String, String)> {
    let pkgs: Vec<_> = ws
        .pkgs
        .values()
        .filter(|p| inst.select.selects(p))
        .collect();
    let [p] = pkgs.as_slice() else {
        bail!(
            "{}: {} packages match {:?}, want exactly one",
            inst.name,
            pkgs.len(),
            inst.select
        );
    };
    let rows_here: Vec<&str> = rows
        .iter()
        .filter(|r| r.select.selects(p))
        .map(|r| r.name)
        .collect();
    if rows_here.len() != 1 {
        bail!(
            "{}: package {} is selected by the instance rows {rows_here:?}, want exactly one",
            inst.name,
            p.name
        );
    }
    if p.meta_str("link-mode") != Some("process") {
        bail!(
            "{}: {} is not link-mode = \"process\": only a provider process is packaged here",
            inst.name,
            p.name
        );
    }
    let bins: Vec<_> = p
        .targets
        .iter()
        .filter(|t| t.kind.iter().any(|k| k == "bin"))
        .collect();
    let [b] = bins.as_slice() else {
        bail!(
            "{}: {} has {} [[bin]] targets, want exactly one",
            inst.name,
            p.name,
            bins.len()
        );
    };
    Ok((p.name.clone(), b.name.clone()))
}

/// One provider dist output, read into memory: [`read_dist`] plus `unsafe-inventory.json`.
#[derive(Clone, Debug)]
pub struct ProviderDist {
    pub dist: DistOutput,
    pub inventory: Vec<u8>,
}

/// Reads `dir/<bin>`, `dir/build-record.v1.json`, `dir/sbom.cdx.json` and `dir/unsafe-inventory.json`.
pub fn read_provider_dist(dir: &Path, bin: &str) -> Result<ProviderDist> {
    let p = dir.join("unsafe-inventory.json");
    Ok(ProviderDist {
        dist: read_dist(dir, bin)?,
        inventory: std::fs::read(&p).with_context(|| format!("reading {}", p.display()))?,
    })
}

/// Every reason `d` cannot become `pkg`'s provider release (empty when it can). `want_profile` is the
/// `--deployment-profile` flag: a must-match check of the record's profile, never its source.
pub fn check_dist(d: &ProviderDist, pkg: &str, bin: &str, want_profile: Option<&str>) -> Findings {
    let mut f = check_release_dist(&d.dist, pkg, bin, want_profile, "a provider release");
    if d.dist.record.unsafe_inventory.sha256 != sha256_hex(&d.inventory) {
        f.err(format!(
            "{bin}: unsafe_inventory.sha256 does not match unsafe-inventory.json"
        ));
    }
    f
}

/// The record checks every release-signed single-binary `.nvx` shares (`package-provider`, `package-service`): `d`
/// is a clean, non-development `card` release build of exactly `pkg`/`bin` that binds its binary and SBOM, with
/// every `NEEDED` in the base set, a server triple and the profile `want_profile` names (if any). `what` names the
/// release in the messages.
pub fn check_release_dist(
    d: &DistOutput,
    pkg: &str,
    bin: &str,
    want_profile: Option<&str>,
    what: &str,
) -> Findings {
    let mut f = Findings::default();
    let r = &d.record;
    for e in build_record_errors(r) {
        f.err(format!("{bin}: build record: {e}"));
    }
    if r.artifact != bin || r.package != pkg {
        f.err(format!(
            "{bin}: the record describes {}/{}, expected {pkg}/{bin}",
            r.package, r.artifact
        ));
    }
    if r.kind() != ArtifactKind::Bin {
        f.err(format!(
            "{bin}: an example record is test tooling and is never packaged (SEAM-01 INV-WS-50)"
        ));
    }
    // SEAM-19 INV-DEP-11: a release-signed provider is a clean, non-development release build
    if r.profile != "release" || r.source.dirty {
        f.err(format!(
            "{bin}: {what} takes clean release builds only (profile {}, dirty {})",
            r.profile, r.source.dirty
        ));
    }
    if is_development_only(&r.profile, &r.features, false) {
        f.err(format!(
            "{bin}: a failpoint or development build is development_only and is never release-signed"
        ));
    }
    if r.artifact_class != "card" {
        f.err(format!(
            "{bin}: artifact_class {} is not card",
            r.artifact_class
        ));
    }
    // SEAM-19 INV-DEP-51: the record binds exactly these bytes
    if r.binary.sha256 != sha256_hex(&d.binary) {
        f.err(format!(
            "{bin}: binary.sha256 does not match the binary in the dist directory"
        ));
    }
    if r.sbom.sha256 != sha256_hex(&d.sbom) {
        f.err(format!("{bin}: sbom.sha256 does not match sbom.cdx.json"));
    }
    // SEAM-16 INV-EXT-10: native dependencies are declared, never inferred; this release declares none, so every
    // NEEDED is V8's base set
    for n in &r.binary.needed {
        if !NEEDED_ALLOW.contains(&n.as_str()) {
            f.err(format!(
                "{bin}: NEEDED {n} is outside the base set; {what} here declares no native dependency"
            ));
        }
    }
    let profile = r.deployment_profile.as_deref().unwrap_or("bluefield");
    if let Some(w) = want_profile
        && w != profile
    {
        f.err(format!(
            "{bin}: --deployment-profile {w} is not the build record's {profile}"
        ));
    }
    if deb::debian_arch(&r.target).is_none() {
        f.err(format!("{bin}: target {} is not a server triple", r.target));
    }
    f
}

/// `extension.unsafe_inventory` from the build's unsafe/FFI inventory (D3, nv-stx6, 2 November 2026):
/// `forbid_unsafe` = no first-party crate in the graph allows `unsafe`; one `ffi[]` entry per third-party native
/// crate, `library` its `links` name (else the crate name), `reason` generated plain text naming only the crate and
/// its version (nv-stx6's ruling 4). `unsafe_crates` is `[]`: honest only while dist does not inventory third-party
/// unsafe crates.
pub fn unsafe_inventory(inventory: &[u8]) -> Result<UnsafeInventory> {
    let inv: Value = serde_json::from_slice(inventory).context("unsafe-inventory.json")?;
    let list = |k: &str| {
        inv.get(k)
            .and_then(Value::as_array)
            .with_context(|| format!("unsafe-inventory.json: {k} is not an array"))
    };
    let forbid_unsafe = list("first_party_unsafe")?.is_empty();
    let mut ffi = Vec::new();
    for t in list("third_party_native")? {
        let s = |k: &str| t.get(k).and_then(Value::as_str);
        let (Some(name), Some(version)) = (s("crate"), s("version")) else {
            bail!("unsafe-inventory.json: a third_party_native entry without crate and version");
        };
        let library = s("links").unwrap_or(name).to_owned();
        let reason = format!("statically linked third-party native code: {name} {version}");
        // V12 plain text (SEAM-16 §3.4.2): at most 256 bytes, no Cc or Cf character, no `{`/`}`, and no path
        let plain = |x: &str| {
            x.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                && !x.contains(['{', '}', '/', '\\'])
        };
        if reason.len() > MAX_REASON_BYTES || !plain(&reason) {
            bail!(
                "unsafe-inventory.json: crate {name:?} {version:?} does not give a plain-text reason"
            );
        }
        ffi.push(FfiDecl { library, reason });
    }
    Ok(UnsafeInventory {
        forbid_unsafe,
        unsafe_crates: Vec::new(),
        ffi,
    })
}

/// The `extension` object of `inst`'s release whose one entrypoint is `bin` (SEAM-16 §3.4.2): the one place every
/// field is decided (see the module doc for the rulings).
pub fn extension(inst: &Instance, bin: &str, inventory: &[u8]) -> Result<ExtensionManifest> {
    let x = ExtensionManifest {
        extension_version: 1,
        required_features: Vec::new(),
        class: ExtensionClass::ProductService,
        product_service_kind: Some(inst.kind),
        // SEAM-16 INV-EXT-02: a provider process, never in-process in the agent (link-mode = "process")
        hosting: Hosting {
            modes: vec![HostingModeKind::ProviderProcess],
            service: None,
            entry: bin.to_owned(),
        },
        native_dependencies: Vec::new(),
        hooks: Vec::new(),
        bundles: Vec::new(),
        // nv-stx6's ruling 1: `provides: []` in v1 (the provided-contract descriptor file has no defined content)
        provides: Vec::new(),
        // the capability registry admits no capability for a product service
        capabilities: Vec::new(),
        egress: Vec::new(),
        callbacks: Vec::new(),
        output_schemas: Vec::new(),
        worker_resources: None,
        properties: ProcessingProperties {
            deterministic: false,
            range_independent: false,
            streaming: false,
        },
        processing_profiles: Vec::new(),
        state_schemas: Vec::new(),
        failure_modes: Vec::new(),
        errors: Vec::new(),
        compatible_profiles: CompatibleProfiles {
            security: Vec::new(),
            transport: Vec::new(),
        },
        unsafe_inventory: unsafe_inventory(inventory)?,
        integration: None,
        upgrade_guidance: None,
        // a product service emits no plugin metrics (WP-D2-02 slice 7's `metrics[]` is for plugins)
        metrics: None,
        // S4.20 P1b-3b2: cp-023 declares its host tick, every 30 s, and the five intake operations it calls inside it;
        // no other release is ticked (SEAM-16 nv-stx6's (1)a: provider releases only)
        tick_s: (inst.name == "cp-023").then_some(CP023_TICK_S),
        tick_capabilities: (inst.name == "cp-023").then(|| {
            TICK_CAPABILITIES
                .iter()
                .map(|n| CapabilityRequest {
                    name: (*n).to_owned(),
                    version: "1".to_owned(),
                    reason: format!("the host tick's intake calls {n}"),
                })
                .collect()
        }),
        extensions: None,
    };
    // the shape V3 checks at step 3, so a field change here that breaks the schema fails at packaging
    ExtensionManifest::from_value(&x.to_value().map_err(|e| anyhow::anyhow!("{e}"))?)
        .map_err(|e| anyhow::anyhow!("extension: {e}"))
}

/// The unsigned manifest template and the files, in `.nvx` order, of `inst`'s release from `d` (already
/// [`check_dist`]ed).
pub fn assemble(
    inst: &Instance,
    d: &ProviderDist,
    ids: &Identities,
    o: &NvxOpts,
) -> Result<(ArtifactManifest, Vec<PackFile>)> {
    let r = &d.dist.record;
    let name = r.package.clone();
    let bin = r.artifact.clone();
    let short_rev = r
        .source
        .revision
        .get(..12)
        .context("source.revision shorter than 12")?;
    let ext = extension(inst, &bin, &d.inventory)?;
    let ext_value = ext.to_value().map_err(|e| anyhow::anyhow!("{e}"))?;
    let Value::Object(ext_map) = ext_value else {
        bail!("extension is not an object");
    };
    // SEAM-16 INV-EXT-08: `privileges` is exactly V10's projection of `extension`
    let privileges = privileges_projection(&ext_map, class_name(ext.class))
        .map_err(|e| anyhow::anyhow!("privileges: {e}"))?;
    let (descriptor, schema_digest) = configless_release_descriptor(&name, SCOPE)
        .map_err(|e| anyhow::anyhow!("descriptor: {e}"))?;
    let entry_path = format!("bin/{bin}");
    let schema_path = format!("config/schemas/{SCOPE}.schema.json");
    let sbom_path = format!("sbom/{bin}.cdx.json");
    let features: Vec<&str> = r
        .cpu_baseline
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    let mut target = json!({
        "triple": r.target,
        "cpu_features": features,
        "glibc_max": r.binary.glibc_max.strip_prefix("GLIBC_").unwrap_or(&r.binary.glibc_max),
        "kernel_min": o.kernel_min,
        "os": [], "bsp": [], "cards": []
    });
    if let Some(p) = &r.deployment_profile {
        target["deployment_profile"] = json!(p);
    }
    let manifest = json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": "provider",
        "name": name,
        "version": r.version,
        "release_id": format!("{name}-{}-{short_rev}", r.version),
        "publisher": {"id": ids.publisher_id, "display": "nv-stx pre-release"},
        "execution_class": execution_class(inst.kind),
        "target": target,
        // nv-stx6's ruling 5: no `mgmt_api`; nvpv/1 ABI 1 is checked in HELLO (SEAM-16 §3.19.5)
        "abi": {},
        "entrypoints": [{"name": bin, "path": entry_path, "kind": "service"}],
        "files": [],
        "dependencies": [],
        "privileges": privileges,
        "resources": {
            "memory_bytes": o.memory_bytes, "memlock_bytes": 0, "cpu_milli": o.cpu_milli,
            "hugepages_2m": 0, "disk_bytes": 0
        },
        // the packed descriptor's schema_digest as bare lowercase hex (SEAM-19 §3.14 `config`, D2), checked by V9
        "config": {"descriptor_path": DESCRIPTOR_PATH, "schema_sha256": hex(&schema_digest)},
        "build": {
            "source_revision": r.source.revision,
            "source_tree_sha256": r.source.tree_sha256,
            "lockfile_sha256": r.lockfile_sha256,
            "toolchain_rustc": r.toolchain.rustc,
            "records": [{"entrypoint": bin, "path": RECORD_PATH}]
        },
        "sbom": {"path": sbom_path, "format": "cyclonedx-json"},
        "license": {"spdx": o.license_spdx, "redistribution": false},
        // SEAM-19 INV-DEP-11: a clean release build (check_dist) under a production policy
        "development_only": false,
        "security_version": o.security_version,
        "total_size_bytes": 0,
        "extension": Value::Object(ext_map),
    });
    let m: ArtifactManifest = serde_json::from_value(manifest).context("provider manifest")?;
    let mut files = vec![
        (entry_path, FileMode::Executable, d.dist.binary.clone()),
        (DESCRIPTOR_PATH.to_owned(), FileMode::ReadOnly, descriptor),
        (schema_path, FileMode::ReadOnly, CONFIGLESS_SCHEMA.to_vec()),
        (sbom_path, FileMode::ReadOnly, d.dist.sbom.clone()),
        (
            RECORD_PATH.to_owned(),
            FileMode::ReadOnly,
            d.dist.record_bytes.clone(),
        ),
        (
            INVENTORY_PATH.to_owned(),
            FileMode::ReadOnly,
            d.inventory.clone(),
        ),
    ];
    if let Some(s) = inst.sysusers {
        files.push((SYSUSERS_PATH.to_owned(), FileMode::ReadOnly, s.to_vec()));
    }
    Ok((m, files))
}

/// The `.nvx` file name: `<name>_<version>_<debian arch>.nvx`.
pub fn file_name(m: &ArtifactManifest) -> Result<String> {
    let arch = deb::debian_arch(m.target.triple.as_str()).context("target triple")?;
    Ok(format!("{}_{}_{arch}.nvx", m.name, m.version))
}

/// Command options.
#[derive(Clone, Debug)]
pub struct Opts {
    pub instance: String,
    pub dist: PathBuf,
    pub out: PathBuf,
    pub deployment_profile: Option<String>,
    pub nvx: NvxOpts,
}

/// Entry point of `package-provider`.
pub fn run(root: &Path, o: &Opts) -> Result<bool> {
    // the stamp gate of `xtask dist` for the build it packages (SEAM-01 §3.21, plan-check A5): drift is refused and
    // pending fragments are noted. Owner ruling R3's strict form (pending refused too) is `package-core`'s alone
    match crate::seam_stamp::dist_gate(root) {
        Ok(None) => {}
        Ok(Some(note)) => println!("package-provider: {note}"),
        Err(e) => {
            eprintln!("package-provider: {e}");
            return Ok(false);
        }
    }
    let Some(inst) = instance(&o.instance) else {
        bail!(
            "package-provider: unknown instance {:?} (one of {:?})",
            o.instance,
            INSTANCES.map(|i| i.name)
        );
    };
    let ws = Workspace::load(root)?;
    let (pkg, bin) = resolve(&ws, inst)?;
    let d = read_provider_dist(&o.dist, &bin)?;
    let f = check_dist(&d, &pkg, &bin, o.deployment_profile.as_deref());
    if !f.ok() {
        return Ok(f.report("package-provider"));
    }
    let ids = crate::core_nvx::load_identities(&o.nvx.trust_policy)?;
    let (template, files) = assemble(inst, &d, &ids, &o.nvx)?;
    let name = file_name(&template)?;
    std::fs::create_dir_all(&o.out).with_context(|| format!("creating {}", o.out.display()))?;
    crate::core_nvx::write_unsigned(&o.out, &name, template, &files, &ids, "package-provider")?;
    Ok(true)
}

// ------------------------------------------------------------------------------------------------ verify-nvx

/// Node facts from a platform file in the format of `schemas/formats/fixtures/artifact/platform-*.json` (the format
/// `tools/fixture-ref/nvx.py` reads). Unknown keys are refused; `note` is ignored.
pub fn platform_from_json(v: &Value) -> Result<(PlatformFacts, u64)> {
    let o = v.as_object().context("platform: not an object")?;
    const KEYS: [&str; 15] = [
        "deployment_profile",
        "host_class",
        "triple",
        "cpu_features",
        "glibc",
        "kernel",
        "os",
        "bsp",
        "doca",
        "card",
        "installed_abis",
        "installed_dependencies",
        "vendor_linked_dependencies",
        "staging_budget_bytes",
        "note",
    ];
    if let Some(k) = o.keys().find(|k| !KEYS.contains(&k.as_str())) {
        bail!("platform: unknown key {k:?}");
    }
    let s = |k: &str| -> Result<String> {
        o.get(k)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .with_context(|| format!("platform: missing string {k}"))
    };
    let opt = |k: &str| o.get(k).and_then(Value::as_str).map(str::to_owned);
    let strs = |v: Option<&Value>, k: &str| -> Result<Vec<String>> {
        v.and_then(Value::as_array)
            .with_context(|| format!("platform: {k} is not an array"))?
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_owned)
                    .context("platform: a non-string entry")
            })
            .collect()
    };
    let deployment_profile = match s("deployment_profile")?.as_str() {
        "bluefield" => DeploymentProfile::Bluefield,
        "generic-host" => DeploymentProfile::GenericHost,
        other => bail!("platform: unknown deployment_profile {other:?}"),
    };
    let mut installed_abis = std::collections::BTreeMap::new();
    for (k, vs) in o
        .get("installed_abis")
        .and_then(Value::as_object)
        .context("platform: installed_abis is not an object")?
    {
        installed_abis.insert(k.clone(), strs(Some(vs), k)?);
    }
    let digests = |k: &str| -> Result<Vec<ArtifactDigest>> {
        strs(o.get(k), k)?
            .iter()
            .map(|d| {
                d.parse::<ArtifactDigest>()
                    .map_err(|e| anyhow::anyhow!("platform: {d}: {e:?}"))
            })
            .collect()
    };
    let installed_dependencies = digests("installed_dependencies")?;
    // reference v15 (SEAM-19 §3.28.2 step 7): optional, absent is none
    let vendor_linked_dependencies = if o.contains_key("vendor_linked_dependencies") {
        digests("vendor_linked_dependencies")?
    } else {
        Vec::new()
    };
    let budget = o
        .get("staging_budget_bytes")
        .and_then(Value::as_u64)
        .context("platform: missing staging_budget_bytes")?;
    Ok((
        PlatformFacts {
            deployment_profile,
            host_class: opt("host_class"),
            triple: s("triple")?,
            cpu_features: strs(o.get("cpu_features"), "cpu_features")?,
            glibc: s("glibc")?,
            kernel: s("kernel")?,
            os: s("os")?,
            bsp: opt("bsp").unwrap_or_default(),
            doca: opt("doca"),
            card: opt("card").unwrap_or_default(),
            installed_abis,
            installed_dependencies,
            vendor_linked_dependencies,
        },
        budget,
    ))
}

/// The production verification `verify-nvx` and the tests run: node authority, the interim node ceilings, the
/// installed host's ABI basis, the given trust policy and trusted time.
pub fn production_verify(
    blob: &[u8],
    trust: &TrustPolicy,
    platform: &PlatformFacts,
    staging_budget_bytes: u64,
    now_unix_s: u64,
    expected: Option<ArtifactDigest>,
) -> Result<std::result::Result<nv_stx_package::Verified, nv_stx_package::VerifyError>> {
    let ceilings = Ceilings::interim_node().map_err(|e| anyhow::anyhow!("ceilings: {e}"))?;
    let p = VerificationPolicy {
        mode: AdmissionMode::Production,
        trust: Some(trust),
        platform,
        abi_basis: AbiBasis::InstalledHost,
        staging_budget_bytes,
        expected_digest: expected,
        now_unix_s: Some(now_unix_s),
        install_authority: InstallAuthority::Node,
        ceilings: Some(&ceilings),
    };
    Ok(verify_slice(blob, &p))
}

/// `verify-nvx` options.
#[derive(Clone, Debug)]
pub struct VerifyOpts {
    pub nvx: PathBuf,
    pub trust_policy: PathBuf,
    pub platform: PathBuf,
    pub now_unix_s: u64,
    pub expected_digest: Option<String>,
}

/// Entry point of `verify-nvx`: prints the verdict and the artifact digest; `Ok(true)` when admitted.
pub fn run_verify(o: &VerifyOpts) -> Result<bool> {
    let read = |p: &Path| std::fs::read(p).with_context(|| format!("reading {}", p.display()));
    let blob = read(&o.nvx)?;
    let trust = TrustPolicy::from_json(&read(&o.trust_policy)?)
        .map_err(|e| anyhow::anyhow!("trust policy: {e:?}"))?;
    let pv: Value = serde_json::from_slice(&read(&o.platform)?).context("platform file")?;
    let (pf, budget) = platform_from_json(&pv)?;
    let expected = o
        .expected_digest
        .as_deref()
        .map(|d| {
            d.parse::<ArtifactDigest>()
                .map_err(|e| anyhow::anyhow!("--expected-digest: {e:?}"))
        })
        .transpose()?;
    match production_verify(&blob, &trust, &pf, budget, o.now_unix_s, expected)? {
        Ok(v) => {
            println!(
                "verify-nvx: admitted artifact_digest={} kind={:?} class={:?} signature={} provenance={} \
                 trust_generation={} policy_class={:?}",
                v.artifact_digest_text(),
                v.manifest.artifact_kind,
                v.manifest.execution_class,
                v.signature_status.as_str(),
                v.provenance_status.as_str(),
                v.trust_generation,
                trust.policy_class
            );
            Ok(true)
        }
        Err(e) => {
            match e.rejection() {
                Some(r) => println!(
                    "verify-nvx: refused {} (step {}): {}",
                    r.code.as_str(),
                    r.step(),
                    r.detail
                ),
                None => println!("verify-nvx: NO DATA (not a verdict): {e:?}"),
            }
            Ok(false)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
