//! `cargo xtask package-profile --pin <nvx>... --out DIR`: the unsigned `profile` `.nvx` that pins core and role
//! releases by digest, and its signing request (S5.3 T5, WP-D4-03 task 5; SEAM-19 §3.14 `profile`, SEAM-23 §3.16
//! offline bundles).
//!
//! - **Input.** One or more already packaged `.nvx` files (`--pin`, repeatable, in the order the profile lists them),
//!   signed or not. Each is read by `nv-stx-package`'s own verifier, target-independent and in development mode with
//!   no trust policy ([`read_pin`]): the container, the manifest's schema and references, every file digest and the
//!   build-record binding (steps 2-4, 9) must hold, and the artifact digest is the verifier's (SHA-256 of the
//!   `manifest.json` entry's bytes). Signature, provenance and freshness are the card's to decide, against the pinned
//!   release's own envelopes; this command only pins exact digests.
//! - **Refusals, before anything is written** ([`check_pins`]): no pin, an unreadable or invalid pin, a pin that is
//!   itself a `profile`, two pins with one digest or one (name, kind), pins of different targets
//!   (`deployment_profile`, triple), and pins of different builds (source revision, tree, lockfile, toolchain).
//! - **The manifest** ([`assemble`]). `artifact_kind` = `execution_class` = `profile`; `dependencies[]` = one
//!   `{name, artifact_kind, artifact_digest}` per pin, in `--pin` order (the pins `plugins import-dir` matches); the
//!   pins' shared target (`deployment_profile` and triple, the highest `glibc_max`, the union of their
//!   `cpu_features`, `--kernel-min`); no entrypoints, units or build records (a profile runs nothing); empty
//!   `privileges` and zero resources; the configless descriptor `package-core` and `package-service` pack; the pins'
//!   shared build projection, so the provenance names the revision the pinned releases were built from; and an SBOM
//!   listing each pin as a CycloneDX component. The manifest validator (`validate_schema`: `files` non-empty;
//!   `validate_references`: `config.descriptor_path` and `sbom.path` listed in `files`) needs exactly those two files.
//! - **The output.** The `.nvx` and `signing-request.json` through `core_nvx::write_unsigned`, so
//!   `tools/signing/nvx-sign.py` signs it unchanged. Nothing here signs (SEAM-19 §3.15; D10).

use crate::core_nvx::{Identities, NvxOpts, PackFile, glibc_key};
use crate::provider_nvx::file_name;
use crate::service_nvx::{CONFIG_PATH, CONFIGLESS_SCHEMA};
use crate::util::sha256_hex;
use anyhow::{Context, Result, anyhow, bail};
use nv_stx_package::json::jcs;
use nv_stx_package::manifest::{ArtifactKind, FileMode};
use nv_stx_package::{
    AdmissionMode, ArtifactDigest, ArtifactManifest, DiscardSink, PrecheckPolicy,
    verify_target_independent,
};
use serde_json::json;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

/// The profile's name when `--name` is not given.
pub const DEFAULT_NAME: &str = "nv-stx-profile";
/// The most bytes read from one pin (twice SEAM-19's 2 GiB artifact bound, for the container's own overhead).
const MAX_PIN_BYTES: u64 = 2 * nv_stx_package::manifest::MAX_ARTIFACT_BYTES;

/// One pinned `.nvx`, as the package verifier read it.
#[derive(Clone, Debug)]
pub struct Pin {
    /// The file as given.
    pub path: PathBuf,
    /// SHA-256 of its `manifest.json` entry (the verifier's).
    pub digest: ArtifactDigest,
    pub manifest: ArtifactManifest,
}

/// Reads the `.nvx` at `path` with the package verifier (steps 2-4 and 9; development mode, no trust policy, no
/// target), so the pin is a well-formed artifact and its digest is the one the card computes.
pub fn read_pin(path: &Path) -> Result<Pin> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("package-profile: cannot read pin {}", path.display()))?;
    let policy = PrecheckPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::MIN,
        },
        trust: None,
        now_unix_s: None,
        expected_digest: None,
        max_bytes: MAX_PIN_BYTES,
    };
    let pc = verify_target_independent(std::io::BufReader::new(file), &policy, &mut DiscardSink)
        .map_err(|e| {
            anyhow!(
                "package-profile: pin {} is not a valid .nvx: {e}",
                path.display()
            )
        })?;
    Ok(Pin {
        path: path.to_owned(),
        digest: pc.artifact_digest,
        manifest: pc.manifest,
    })
}

/// `(name, kind, digest)` of `p`, for messages.
fn label(p: &Pin) -> String {
    format!(
        "{} ({}) {} [{}]",
        p.manifest.name,
        p.manifest.artifact_kind,
        p.digest,
        p.path.display()
    )
}

/// `deployment_profile/triple` of `p` (absent profile = `bluefield`, SEAM-19 0.16 §3.28.2).
fn target_of(p: &Pin) -> String {
    let t = &p.manifest.target;
    format!(
        "{}/{}",
        t.deployment_profile.unwrap_or_default().as_str(),
        t.triple
    )
}

/// Every reason `pins` cannot be one profile's pins; `Ok` when they can.
pub fn check_pins(pins: &[Pin]) -> Result<()> {
    let Some(first) = pins.first() else {
        bail!("package-profile: no --pin; a profile pins at least one .nvx");
    };
    for (i, p) in pins.iter().enumerate() {
        if p.manifest.artifact_kind == ArtifactKind::Profile {
            bail!(
                "package-profile: pin {} is itself a profile; a profile pins core and role releases, never another profile",
                label(p)
            );
        }
        for q in pins.iter().take(i) {
            if q.digest == p.digest {
                bail!(
                    "package-profile: duplicate pin: {} and {} have one digest",
                    q.path.display(),
                    label(p)
                );
            }
            if (&q.manifest.name, q.manifest.artifact_kind)
                == (&p.manifest.name, p.manifest.artifact_kind)
            {
                bail!(
                    "package-profile: duplicate pin: {} and {} are both {} ({}); a profile pins one release of each",
                    label(q),
                    label(p),
                    p.manifest.name,
                    p.manifest.artifact_kind
                );
            }
        }
        if target_of(p) != target_of(first) {
            bail!(
                "package-profile: mixed targets: {} is {}, {} is {}; a profile pins one (deployment_profile, triple)",
                label(first),
                target_of(first),
                label(p),
                target_of(p)
            );
        }
        let (a, b) = (&first.manifest.build, &p.manifest.build);
        if (
            &a.source_revision,
            &a.source_tree_sha256,
            &a.lockfile_sha256,
            &a.toolchain_rustc,
        ) != (
            &b.source_revision,
            &b.source_tree_sha256,
            &b.lockfile_sha256,
            &b.toolchain_rustc,
        ) {
            bail!(
                "package-profile: mixed builds: {} and {} differ in source revision, tree, lockfile or toolchain; a profile pins the releases of one build",
                label(first),
                label(p)
            );
        }
    }
    Ok(())
}

/// The profile's options beyond the pins.
#[derive(Clone, Debug)]
pub struct ProfileSpec {
    /// The profile's `name` (default [`DEFAULT_NAME`]).
    pub name: Option<String>,
    /// The profile's `version` (default: the pins' one version).
    pub version: Option<String>,
}

/// The manifest template and the files, in `.nvx` order, of the profile pinning `pins` (already [`check_pins`]ed).
pub fn assemble(
    pins: &[Pin],
    spec: &ProfileSpec,
    ids: &Identities,
    o: &NvxOpts,
) -> Result<(ArtifactManifest, Vec<PackFile>)> {
    check_pins(pins)?;
    let Some(first) = pins.first().map(|p| &p.manifest) else {
        bail!("package-profile: no --pin");
    };
    let name = spec.name.as_deref().unwrap_or(DEFAULT_NAME);
    let version = match &spec.version {
        Some(v) => v.clone(),
        None => {
            if let Some(p) = pins.iter().find(|p| p.manifest.version != first.version) {
                bail!(
                    "package-profile: the pins have different versions ({} and {}); pass --version",
                    first.version,
                    p.manifest.version
                );
            }
            first.version.clone()
        }
    };
    let b = &first.build;
    let short_rev = b
        .source_revision
        .get(..12)
        .context("source_revision shorter than 12")?;
    let mut glibc = (0, 0);
    let mut glibc_text = String::new();
    let mut cpu: Vec<&str> = Vec::new();
    for p in pins {
        let t = &p.manifest.target;
        let k = glibc_key(&t.glibc_max)?;
        if k > glibc {
            glibc = k;
            glibc_text.clone_from(&t.glibc_max);
        }
        for f in &t.cpu_features {
            if !cpu.contains(&f.as_str()) {
                cpu.push(f);
            }
        }
    }
    let deps: Vec<_> = pins
        .iter()
        .map(|p| {
            json!({"name": p.manifest.name, "artifact_kind": p.manifest.artifact_kind,
                   "artifact_digest": p.digest.to_string()})
        })
        .collect();
    let sbom_path = format!("share/sbom.{name}.cdx.json");
    let components: Vec<_> = pins
        .iter()
        .map(|p| {
            let d = p.digest.to_string();
            json!({"type": "application", "name": p.manifest.name, "version": p.manifest.version,
                   "bom-ref": d,
                   "hashes": [{"alg": "SHA-256", "content": d.strip_prefix("sha256:").unwrap_or(&d)}],
                   "properties": [{"name": "nv-stx:artifact_kind", "value": p.manifest.artifact_kind},
                                  {"name": "nv-stx:release_id", "value": p.manifest.release_id}]})
        })
        .collect();
    let sbom = jcs(
        &json!({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "name": name, "version": version}},
        "components": components}),
    )
    .map_err(|e| anyhow!("profile sbom: {e}"))?;
    let manifest = json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": "profile",
        "name": name,
        "version": version,
        "release_id": format!("{name}-{version}-{short_rev}"),
        "publisher": {"id": ids.publisher_id, "display": "nv-stx pre-release"},
        "execution_class": "profile",
        "target": {
            "triple": first.target.triple,
            "deployment_profile": first.target.deployment_profile.unwrap_or_default(),
            "cpu_features": cpu,
            "glibc_max": glibc_text,
            "kernel_min": o.kernel_min,
            "os": [], "bsp": [], "cards": []
        },
        "abi": {},
        "entrypoints": [],
        "files": [],
        // the profile's pins (SEAM-19 §3.14; `plugins import-dir` matches them by digest, name and kind, SEAM-23 §3.16)
        "dependencies": deps,
        "privileges": {},
        "resources": {
            "memory_bytes": 0, "memlock_bytes": 0, "cpu_milli": 0, "hugepages_2m": 0, "disk_bytes": 0
        },
        "config": {"descriptor_path": CONFIG_PATH, "schema_sha256": sha256_hex(CONFIGLESS_SCHEMA)},
        "build": {
            "source_revision": b.source_revision,
            "source_tree_sha256": b.source_tree_sha256,
            "lockfile_sha256": b.lockfile_sha256,
            "toolchain_rustc": b.toolchain_rustc,
            "records": []
        },
        "sbom": {"path": sbom_path, "format": "cyclonedx-json"},
        "license": {"spdx": o.license_spdx, "redistribution": false},
        // SEAM-19 INV-DEP-11: a release profile under a production policy
        "development_only": false,
        "security_version": o.security_version,
        "total_size_bytes": 0
    });
    let m: ArtifactManifest = serde_json::from_value(manifest).context("profile manifest")?;
    let files = vec![
        (
            CONFIG_PATH.to_owned(),
            FileMode::ReadOnly,
            CONFIGLESS_SCHEMA.to_vec(),
        ),
        (sbom_path, FileMode::ReadOnly, sbom),
    ];
    Ok((m, files))
}

/// Command options.
#[derive(Clone, Debug)]
pub struct Opts {
    pub pins: Vec<PathBuf>,
    pub out: PathBuf,
    pub spec: ProfileSpec,
    pub nvx: NvxOpts,
}

/// Entry point of `package-profile`. Every refusal happens before the output directory is touched.
pub fn run(o: &Opts) -> Result<bool> {
    let pins = o
        .pins
        .iter()
        .map(|p| read_pin(p))
        .collect::<Result<Vec<_>>>()?;
    check_pins(&pins)?;
    let ids = crate::core_nvx::load_identities(&o.nvx.trust_policy)?;
    let (template, files) = assemble(&pins, &o.spec, &ids, &o.nvx)?;
    let name = file_name(&template)?;
    for p in &pins {
        println!("package-profile: pin {}", label(p));
    }
    std::fs::create_dir_all(&o.out).with_context(|| format!("creating {}", o.out.display()))?;
    crate::core_nvx::write_unsigned(&o.out, &name, template, &files, &ids, "package-profile")?;
    Ok(true)
}

#[cfg(test)]
mod tests;
