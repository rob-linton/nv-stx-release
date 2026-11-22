//! `cargo xtask package-core --nvx`: the core-only `.nvx` around the core `.deb` (WP-D0-02 task 2; SEAM-19 §3.14,
//! §3.16), plus the signing request the signing host turns into the release and provenance envelopes (task 3).
//!
//! The artifact follows SEAM-19 OD-DEP-34's recommended default (a), the pilot's interim: the three core binaries are
//! the manifest's entrypoints, so verification step 9 sees their ELF facts, and the `.deb` rides beside them as
//! `payload/<deb>`; the bootstrap tool's byte-identity check before install is that tool's work, not this one's.
//!
//! Nothing here signs. Signing is never done on a builder (SEAM-19 §3.15; D10): this writes the unsigned `.nvx` and
//! `signing-request.json` = `{schema, artifact, artifact_digest, manifest, provenance}` (the JCS `manifest.json`
//! bytes and the in-toto provenance statement, base64). `tools/signing/nvx-sign.py` on the signing host derives the
//! release statement from the manifest itself, signs both, and appends the envelopes to the `.nvx`.
//!
//! The publisher, builder and source repository are the given trust policy's (each must be its only entry), so the
//! package names exactly the identities its policy admits; the verifier on the node is the independent check.

use crate::package_core::{CORE_BINARIES, DistOutput};
use crate::util::sha256_hex;
use anyhow::{Context, Result, bail};
use nv_stx_package::json::{jcs, parse_strict};
use nv_stx_package::manifest::FileMode;
use nv_stx_package::{ArtifactManifest, ArtifactWriter, FileSource, TrustPolicy, WriterFile};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// The `signing-request.json` schema (read by `tools/signing/nvx-sign.py`).
pub const REQUEST_SCHEMA: &str = "nv-stx.signing-request.v1";
/// The in-toto build type the verifier admits for a `cargo xtask dist` build (`nv-stx-package` step 11).
pub const BUILD_TYPE: &str = nv_stx_package::BUILD_TYPE_XTASK_DIST;
/// The configless descriptor (SEAM-16 INV-EXT-45 form), as `nv_stx_package::assemble` uses.
const CONFIG_PATH: &str = "share/config.schema.json";
const CONFIGLESS_SCHEMA: &[u8] = br#"{"additionalProperties":false,"type":"object"}"#;

/// The values neither the build records nor the trust policy supply (SEAM-19 has no default for them).
#[derive(Clone, Debug)]
pub struct NvxOpts {
    pub trust_policy: PathBuf,
    pub kernel_min: String,
    pub memory_bytes: u64,
    pub cpu_milli: u64,
    pub security_version: u32,
    pub license_spdx: String,
}

/// The identities the package claims, from the trust policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identities {
    pub publisher_id: String,
    pub builder_id: String,
    pub source_repository: String,
}

/// The policy's one publisher, one builder and one allowed source repository.
pub fn identities(policy: &TrustPolicy) -> Result<Identities> {
    let [publisher] = policy.publishers.as_slice() else {
        bail!("the trust policy must list exactly one publisher");
    };
    let [builder] = policy.builders.as_slice() else {
        bail!("the trust policy must list exactly one builder");
    };
    let [repo] = builder.allowed_source_repos.as_slice() else {
        bail!("the trust policy's builder must allow exactly one source repository");
    };
    Ok(Identities {
        publisher_id: publisher.publisher_id.clone(),
        builder_id: builder.builder_id.clone(),
        source_repository: repo.clone(),
    })
}

fn text<'v>(v: &'v Value, path: &[&str]) -> Result<&'v str> {
    path.iter()
        .try_fold(v, |acc, k| acc.get(*k))
        .and_then(Value::as_str)
        .with_context(|| format!("build record: missing string {}", path.join(".")))
}

/// `GLIBC_2.35` → `(2, 35)`; the comparison key for the package's `glibc_max`.
pub(crate) fn glibc_key(s: &str) -> Result<(u32, u32)> {
    let v = s.strip_prefix("GLIBC_").unwrap_or(s);
    let (a, b) = v
        .split_once('.')
        .with_context(|| format!("glibc version {s:?}"))?;
    Ok((a.parse()?, b.parse()?))
}

/// The entry kind of each core binary (SEAM-19 §3.9: the agent is the one resident service).
fn entry_kind(bin: &str) -> &'static str {
    if bin == "nv-stx-agent" {
        "service"
    } else {
        "tool"
    }
}

/// One packaged file: its `.nvx` path, mode and bytes.
pub type PackFile = (String, FileMode, Vec<u8>);

/// The unsigned manifest template and the files, in `.nvx` order. `development_only` is `package-core
/// --development-only`; the manifest's `development_only` is also `true` whenever a record is a dev or fault point
/// build ([`crate::package_core::is_development_core`]).
pub fn assemble(
    d: &[DistOutput; 3],
    deb_name: &str,
    deb: &[u8],
    ids: &Identities,
    o: &NvxOpts,
    development_only: bool,
) -> Result<(ArtifactManifest, Vec<PackFile>)> {
    let development_only = crate::package_core::is_development_core(d, development_only);
    let recs: Vec<Value> = d
        .iter()
        .map(|x| {
            parse_strict(&x.record_bytes, true).map_err(|e| anyhow::anyhow!("build record: {e}"))
        })
        .collect::<Result<_>>()?;
    let a = &recs[0];
    let version = text(a, &["version"])?;
    let revision = text(a, &["source", "revision"])?;
    let short_rev = revision
        .get(..12)
        .context("source.revision shorter than 12")?;
    let cpu = text(a, &["cpu_baseline"])?;
    let mut glibc = (0, 0);
    let mut glibc_text = String::new();
    for r in &recs {
        if text(r, &["cpu_baseline"])? != cpu {
            bail!("the three builds have different cpu baselines");
        }
        for k in ["lockfile_sha256"] {
            if text(r, &[k])? != text(a, &[k])? {
                bail!("the three builds have different {k}");
            }
        }
        if text(r, &["source", "tree_sha256"])? != text(a, &["source", "tree_sha256"])? {
            bail!("the three builds have different source trees");
        }
        let g = text(r, &["binary", "glibc_max"])?;
        if glibc_key(g)? > glibc {
            glibc = glibc_key(g)?;
            glibc_text = g.strip_prefix("GLIBC_").unwrap_or(g).to_owned();
        }
    }
    // the record's baseline is one comma-joined list (`aes,crc,lse,...`); the manifest lists each feature
    let features: Vec<&str> = cpu.split(',').filter(|s| !s.is_empty()).collect();
    let mut target = json!({
        "triple": text(a, &["target"])?,
        "cpu_features": features,
        "glibc_max": glibc_text,
        "kernel_min": o.kernel_min,
        "os": [], "bsp": [], "cards": []
    });
    if let Some(p) = a.get("deployment_profile").and_then(Value::as_str) {
        target["deployment_profile"] = json!(p);
    }
    let mut files = Vec::new();
    let mut entrypoints = Vec::new();
    let mut records = Vec::new();
    for ((bin, _), x) in CORE_BINARIES.iter().zip(d) {
        let path = format!("bin/{bin}");
        entrypoints.push(json!({"name": bin, "path": path, "kind": entry_kind(bin)}));
        files.push((path, FileMode::Executable, x.binary.clone()));
    }
    files.push((
        format!("payload/{deb_name}"),
        FileMode::ReadOnly,
        deb.to_vec(),
    ));
    for ((bin, _), x) in CORE_BINARIES.iter().zip(d) {
        let path = format!("share/build-record.{bin}.json");
        records.push(json!({"entrypoint": bin, "path": path}));
        files.push((path, FileMode::ReadOnly, x.record_bytes.clone()));
    }
    for ((bin, _), x) in CORE_BINARIES.iter().zip(d) {
        files.push((
            format!("share/sbom.{bin}.cdx.json"),
            FileMode::ReadOnly,
            x.sbom.clone(),
        ));
    }
    files.push((
        CONFIG_PATH.into(),
        FileMode::ReadOnly,
        CONFIGLESS_SCHEMA.to_vec(),
    ));
    let manifest = json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": "core",
        "name": "nv-stx-core",
        "version": version,
        "release_id": format!("nv-stx-core-{version}-{short_rev}"),
        "publisher": {"id": ids.publisher_id, "display": "nv-stx pre-release"},
        "execution_class": "core",
        "target": target,
        "abi": {},
        "entrypoints": entrypoints,
        "files": [],
        "dependencies": [],
        "privileges": {},
        "resources": {
            "memory_bytes": o.memory_bytes, "memlock_bytes": 0, "cpu_milli": o.cpu_milli,
            "hugepages_2m": 0, "disk_bytes": 0
        },
        "config": {"descriptor_path": CONFIG_PATH, "schema_sha256": sha256_hex(CONFIGLESS_SCHEMA)},
        "build": {
            "source_revision": revision,
            "source_tree_sha256": text(a, &["source", "tree_sha256"])?,
            "lockfile_sha256": text(a, &["lockfile_sha256"])?,
            "toolchain_rustc": text(a, &["toolchain", "rustc"])?,
            "records": records
        },
        "sbom": {"path": "share/sbom.nv-stx-agent.cdx.json", "format": "cyclonedx-json"},
        "license": {"spdx": o.license_spdx, "redistribution": false},
        // SEAM-19 INV-DEP-11: false only for a release core (check_dists: clean release builds, no fault point), which
        // production admission takes; a development core (SEAM-17 §3.18.6) is true and refused there (step 14)
        "development_only": development_only,
        "security_version": o.security_version,
        "total_size_bytes": 0
    });
    let m: ArtifactManifest = serde_json::from_value(manifest).context("core manifest")?;
    Ok((m, files))
}

/// The in-toto v1 provenance statement for `digest_hex` (the verifier's step 11 shape).
pub fn provenance(
    artifact: &str,
    digest_hex: &str,
    revision: &str,
    ids: &Identities,
) -> Result<Vec<u8>> {
    provenance_as(artifact, digest_hex, revision, ids, BUILD_TYPE, None)
}

/// [`provenance`] with the given `buildType` and, when given, the build's resolved parameters as
/// `buildDefinition.internalParameters` (SLSA provenance v1; step 11 reads neither beyond the type).
pub fn provenance_as(
    artifact: &str,
    digest_hex: &str,
    revision: &str,
    ids: &Identities,
    build_type: &str,
    internal: Option<&Value>,
) -> Result<Vec<u8>> {
    let mut st = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": artifact, "digest": {"sha256": digest_hex}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": build_type,
                "externalParameters": {
                    "source_repository": ids.source_repository,
                    "source_revision": revision
                }
            },
            "runDetails": {"builder": {"id": ids.builder_id}}
        }
    });
    if let Some(p) = internal {
        st["predicate"]["buildDefinition"]["internalParameters"] = p.clone();
    }
    jcs(&st).map_err(|e| anyhow::anyhow!("provenance: {e}"))
}

fn b64(data: &[u8]) -> String {
    nv_stx_package::dsse::b64_encode(data)
}

/// The identities of the trust policy at `path` ([`identities`]).
pub fn load_identities(path: &Path) -> Result<Identities> {
    let policy_bytes =
        std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let policy = TrustPolicy::from_json(&policy_bytes)
        .map_err(|e| anyhow::anyhow!("trust policy {}: {e:?}", path.display()))?;
    identities(&policy)
}

/// Writes the unsigned `nv-stx-core_<v>_<arch>.nvx` and `signing-request.json` into `out`; returns the `.nvx` name.
/// `development_only` as [`assemble`].
pub fn write(
    out: &Path,
    d: &[DistOutput; 3],
    deb_name: &str,
    deb: &[u8],
    o: &NvxOpts,
    development_only: bool,
) -> Result<String> {
    let ids = load_identities(&o.trust_policy)?;
    let (template, files) = assemble(d, deb_name, deb, &ids, o, development_only)?;
    let name = deb_name
        .strip_suffix(".deb")
        .map(|s| format!("{s}.nvx"))
        .context("the .deb name")?;
    write_unsigned(out, &name, template, &files, &ids, "package-core")?;
    Ok(name)
}

/// Writes the unsigned `.nvx` `name` (from the manifest template and the files, in `.nvx` order) and
/// `signing-request.json` = `{schema, artifact, artifact_digest, manifest, provenance}` into `out`, each by atomic
/// rename; returns the artifact digest text. The one request writer of `package-core --nvx` and `package-provider
/// --nvx`: `tools/signing/nvx-sign.py` takes exactly this request.
pub fn write_unsigned(
    out: &Path,
    name: &str,
    template: ArtifactManifest,
    files: &[PackFile],
    ids: &Identities,
    tool: &str,
) -> Result<String> {
    write_unsigned_as(out, name, template, files, ids, tool, BUILD_TYPE, None)
}

/// [`write_unsigned`] whose provenance names `build_type` and, when given, the build's resolved parameters
/// ([`provenance_as`]; `package-native-dep`'s native CMake build).
#[allow(clippy::too_many_arguments)] // the request writer's inputs, each one named
pub fn write_unsigned_as(
    out: &Path,
    name: &str,
    template: ArtifactManifest,
    files: &[PackFile],
    ids: &Identities,
    tool: &str,
    build_type: &str,
    internal: Option<&Value>,
) -> Result<String> {
    let sources: Vec<&dyn FileSource> =
        files.iter().map(|(_, _, b)| b as &dyn FileSource).collect();
    let wf = files
        .iter()
        .zip(&sources)
        .map(|((p, m, _), s)| WriterFile {
            path: p.clone(),
            mode: *m,
            source: *s,
        })
        .collect();
    let w = ArtifactWriter::new(template, wf).map_err(|e| anyhow::anyhow!("{tool} .nvx: {e}"))?;
    let digest = w.artifact_digest().to_string();
    let hex = digest
        .strip_prefix("sha256:")
        .context("artifact digest form")?;
    let prov = provenance_as(
        name,
        hex,
        &w.manifest().build.source_revision,
        ids,
        build_type,
        internal,
    )?;
    let mut buf = Vec::new();
    w.write_to(&mut buf, &[])
        .map_err(|e| anyhow::anyhow!("{tool} .nvx: {e}"))?;
    let request = json!({
        "schema": REQUEST_SCHEMA,
        "artifact": name,
        "artifact_digest": digest,
        "manifest": b64(w.manifest_bytes()),
        "provenance": b64(&prov),
    });
    let put = |n: &str, b: &[u8]| -> Result<()> {
        let tmp = out.join(format!("{n}.tmp"));
        std::fs::write(&tmp, b).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, out.join(n)).with_context(|| format!("renaming {}", tmp.display()))
    };
    put(name, &buf)?;
    put(
        "signing-request.json",
        serde_json::to_string_pretty(&request)?.as_bytes(),
    )?;
    println!(
        "{tool}: wrote {} (unsigned, {} bytes, artifact digest {digest}) and signing-request.json",
        out.join(name).display(),
        buf.len()
    );
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_core::tests::three;

    fn policy_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/trust/pre-release.trust-policy.json")
    }

    fn opts() -> NvxOpts {
        NvxOpts {
            trust_policy: policy_path(),
            kernel_min: "5.15".into(),
            memory_bytes: 256 << 20,
            cpu_milli: 1000,
            security_version: 1,
            license_spdx: "LicenseRef-nv-stx".into(),
        }
    }

    fn b64d(v: &Value) -> Vec<u8> {
        nv_stx_package::dsse::b64_decode(v.as_str().unwrap()).unwrap()
    }

    /// SEAM-19 INV-DEP-49: the packer and the installer agree on what a core package holds. The `.deb` is built
    /// as `package_core::run` builds it, from the real `packaging/core` tree, wrapped by this module's `write`, then
    /// checked by the root updater's own call (`check_core_deb_pinned`, `nv-stx-helper core-update` steps 2-4) on the
    /// signing request's manifest bytes and artifact digest. A unit type, path or mode the packer ships and the
    /// installer refuses turns this red (on 10 Nov 2026 `nv-stx-provider@.socket`, S1.2 x86 attempt 4).
    #[test]
    fn the_packaged_core_passes_the_installers_check() {
        use crate::package_core::{control, layout, tests::packaging};
        use nv_stx_build::deb::{self, DebSpec, Entry};
        let d = three();
        let entries = layout(&packaging(), &d).unwrap();
        assert!(
            entries.iter().any(|e| matches!(e,
                Entry::File { path, .. } if path == "/usr/lib/systemd/system/nv-stx-provider@.socket")),
            "the packaging tree ships the provider socket unit"
        );
        let arch = deb::debian_arch(&d[0].record.target).unwrap();
        let spec = DebSpec {
            control: control(&d[0].record.version, arch),
            entries,
            mtime: 1_793_491_200,
        };
        let bytes = deb::build(&spec).unwrap();
        let name = deb::file_name(&spec.control);
        let dir = std::env::temp_dir().join(format!("core-nvx-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        write(&dir, &d, &name, &bytes, &opts(), false).unwrap();
        let req: Value =
            serde_json::from_slice(&std::fs::read(dir.join("signing-request.json")).unwrap())
                .unwrap();
        let mbytes = b64d(&req["manifest"]);
        let pin: nv_stx_package::ArtifactDigest =
            req["artifact_digest"].as_str().unwrap().parse().unwrap();
        let checked = nv_stx_package::core_deb::check_core_deb_pinned(&mbytes, &pin, bytes.clone())
            .unwrap_or_else(|r| panic!("the installer refuses the packaged core: {r:?}"));
        assert_eq!(checked.bytes(), bytes.as_slice());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_core_nvx_and_its_request_name_one_artifact() {
        let dir = std::env::temp_dir().join(format!("core-nvx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let deb = b"!<arch>\ndebian-binary".to_vec();
        let deb_name = "nv-stx-core_0.1.0_amd64.deb";
        let name = write(&dir, &three(), deb_name, &deb, &opts(), false).unwrap();
        assert_eq!(name, "nv-stx-core_0.1.0_amd64.nvx");
        let req: Value =
            serde_json::from_slice(&std::fs::read(dir.join("signing-request.json")).unwrap())
                .unwrap();
        assert_eq!(req["schema"], REQUEST_SCHEMA);
        assert_eq!(req["artifact"], name.as_str());
        // the request's digest is the SHA-256 of its manifest bytes, and those bytes are the .nvx's manifest.json
        let mbytes = b64d(&req["manifest"]);
        assert_eq!(
            req["artifact_digest"],
            format!("sha256:{}", sha256_hex(&mbytes)).as_str()
        );
        let nvx = std::fs::read(dir.join(&name)).unwrap();
        assert!(nvx.windows(mbytes.len()).any(|w| w == mbytes.as_slice()));
        let m: Value = serde_json::from_slice(&mbytes).unwrap();
        assert_eq!(m["artifact_kind"], "core");
        assert_eq!(m["publisher"]["id"], "nv-stx-prerelease");
        assert_eq!(m["development_only"], false);
        assert_eq!(m["target"]["deployment_profile"], "generic-host");
        let eps: Vec<_> = m["entrypoints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].clone())
            .collect();
        assert_eq!(eps, ["nv-stx-agent", "nv-stx-helper", "nv-stxctl"]);
        assert_eq!(m["entrypoints"][0]["kind"], "service");
        let payload = m["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == format!("payload/{deb_name}").as_str())
            .expect("the .deb is a listed file");
        assert_eq!(payload["sha256"], sha256_hex(&deb).as_str());
        // the provenance statement names this artifact, this revision and the policy's builder and repository
        let p: Value = serde_json::from_slice(&b64d(&req["provenance"])).unwrap();
        assert_eq!(
            p["subject"][0]["digest"]["sha256"],
            sha256_hex(&mbytes).as_str()
        );
        assert_eq!(p["subject"][0]["name"], name.as_str());
        assert_eq!(
            p["predicate"]["runDetails"]["builder"]["id"],
            "nv-stx-prerelease-fleet-signer"
        );
        let ext = &p["predicate"]["buildDefinition"]["externalParameters"];
        assert_eq!(ext["source_repository"], "github.com/rob-linton/nv-stx");
        assert_eq!(ext["source_revision"], m["build"]["source_revision"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SEAM-17 §3.18.6, SEAM-19 INV-DEP-11: the core manifest's `development_only`. ALLOW: `--development-only` over
    /// the S2.13 fault point records (dev, dirty, `dev-failpoints`) writes `true`, and so does the flag over release
    /// records. DENY: dev or fault point records never write `false`, even without the flag (the package step refuses
    /// them first; this is the manifest's own rule). PRESERVE: clean release records without the flag write `false`.
    #[test]
    fn the_core_manifest_is_development_only_for_a_development_core() {
        let ids = load_identities(&policy_path()).unwrap();
        let deb = b"!<arch>\ndebian-binary".to_vec();
        let flag = |d: &[DistOutput; 3], development_only: bool| {
            let (m, _) = assemble(
                d,
                "nv-stx-core_0.1.0_amd64.deb",
                &deb,
                &ids,
                &opts(),
                development_only,
            )
            .unwrap();
            m.development_only
        };
        let mut fp = three();
        for o in &mut fp {
            o.record.profile = "dev".into();
            o.record.source.dirty = true;
            let mut v: Value = serde_json::from_slice(&o.record_bytes).unwrap();
            v["profile"] = json!("dev");
            v["source"]["dirty"] = json!(true);
            o.record_bytes = serde_json::to_vec(&v).unwrap();
        }
        fp[0].record.features.push("dev-failpoints".into());
        assert!(flag(&fp, true), "ALLOW: the fault point development core");
        assert!(flag(&three(), true), "ALLOW: the flag over release records");
        assert!(
            flag(&fp, false),
            "DENY: a fault point build is never development_only = false"
        );
        assert!(!flag(&three(), false), "PRESERVE: the release core");
        // the .nvx written for the development core carries it in its manifest bytes
        let dir = std::env::temp_dir().join(format!("core-nvx-dev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        write(
            &dir,
            &fp,
            "nv-stx-core_0.1.0_amd64.deb",
            &deb,
            &opts(),
            true,
        )
        .unwrap();
        let req: Value =
            serde_json::from_slice(&std::fs::read(dir.join("signing-request.json")).unwrap())
                .unwrap();
        let m: Value = serde_json::from_slice(&b64d(&req["manifest"])).unwrap();
        assert_eq!(m["development_only"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_policy_with_two_builders_or_repositories_is_refused() {
        let base: Value = serde_json::from_slice(&std::fs::read(policy_path()).unwrap()).unwrap();
        let ids = identities(&TrustPolicy::from_json(&serde_json::to_vec(&base).unwrap()).unwrap())
            .unwrap();
        assert_eq!(
            ids.publisher_id, "nv-stx-prerelease",
            "PRESERVE: the shipped policy names one of each"
        );
        let mut two = base.clone();
        two["builders"][0]["allowed_source_repos"]
            .as_array_mut()
            .unwrap()
            .push(json!("github.com/example/other"));
        let p = TrustPolicy::from_json(&serde_json::to_vec(&two).unwrap()).unwrap();
        assert!(
            identities(&p).is_err(),
            "DENY: the package never picks one of two repositories"
        );
    }

    #[test]
    fn glibc_max_is_the_highest_of_the_three() {
        assert!(glibc_key("GLIBC_2.35").unwrap() > glibc_key("GLIBC_2.9").unwrap());
        assert!(glibc_key("nonsense").is_err());
    }
}
