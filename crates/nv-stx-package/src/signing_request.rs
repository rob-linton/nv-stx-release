//! The unsigned release and its `signing-request.json` (SEAM-19 §3.15; D10): the one request writer of every release
//! packager, `cargo xtask package-{core,provider,service,profile,native-dep,runtime} --nvx` and `nv-stx-plugin pack
//! --release` (S4.23 T2 P4; moved here from `tools/xtask/src/core_nvx.rs` so the plugin packager, which xtask cannot
//! link, writes the same bytes).
//!
//! Nothing here signs or does I/O. The request is `{schema, artifact, artifact_digest, manifest, provenance}`: the
//! artifact's file name, its digest, the JCS `manifest.json` bytes and the in-toto provenance statement, both base64.
//! `tools/signing/nvx-sign.py` on the signing host takes exactly this request, derives the release statement from the
//! manifest itself, signs both and appends the envelopes to the `.nvx`.
//!
//! The publisher, builder and source repository are the given trust policy's (each must be its only entry), so the
//! package names exactly the identities its policy admits; the verifier on the node is the independent check.

use crate::manifest::{ArtifactManifest, FileMode};
use crate::trust::TrustPolicy;
use crate::writer::{ArtifactWriter, FileSource, WriterFile};
use serde_json::{Value, json};

/// The `signing-request.json` schema (read by `tools/signing/nvx-sign.py`).
pub const REQUEST_SCHEMA: &str = "nv-stx.signing-request.v1";

/// The identities a release package claims, from its trust policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identities {
    pub publisher_id: String,
    pub builder_id: String,
    pub source_repository: String,
}

/// The policy's one publisher, one builder and that builder's one allowed source repository.
pub fn identities(policy: &TrustPolicy) -> Result<Identities, String> {
    let [publisher] = policy.publishers.as_slice() else {
        return Err("the trust policy must list exactly one publisher".into());
    };
    let [builder] = policy.builders.as_slice() else {
        return Err("the trust policy must list exactly one builder".into());
    };
    let [repo] = builder.allowed_source_repos.as_slice() else {
        return Err("the trust policy's builder must allow exactly one source repository".into());
    };
    Ok(Identities {
        publisher_id: publisher.publisher_id.clone(),
        builder_id: builder.builder_id.clone(),
        source_repository: repo.clone(),
    })
}

/// The in-toto v1 provenance statement (the verifier's step 11 shape) for the artifact `artifact` whose digest is
/// `digest_hex`, naming `build_type` and, when given, the build's resolved parameters as
/// `buildDefinition.internalParameters` (SLSA provenance v1; step 11 reads neither beyond the type). JCS bytes.
pub fn provenance(
    artifact: &str,
    digest_hex: &str,
    revision: &str,
    ids: &Identities,
    build_type: &str,
    internal: Option<&Value>,
) -> Result<Vec<u8>, String> {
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
    if let Some(p) = internal
        && let Some(def) = st
            .get_mut("predicate")
            .and_then(|p| p.get_mut("buildDefinition"))
            .and_then(Value::as_object_mut)
    {
        def.insert("internalParameters".into(), p.clone());
    }
    crate::json::jcs(&st).map_err(|e| format!("provenance: {e}"))
}

/// One unsigned release: the `.nvx` bytes, the `signing-request.json` bytes and the artifact digest text.
#[derive(Clone, Debug)]
pub struct UnsignedRelease {
    pub nvx: Vec<u8>,
    pub request: Vec<u8>,
    pub artifact_digest: String,
}

/// The unsigned `.nvx` named `name` (from the manifest template and the files, in `.nvx` order) and its signing
/// request, whose provenance names `build_type` and, when given, `internal` ([`provenance`]). The request is pretty
/// JSON (the form every packager has written since WP-D0-02 task 3).
pub fn unsigned_release(
    name: &str,
    template: ArtifactManifest,
    files: &[(String, FileMode, Vec<u8>)],
    ids: &Identities,
    build_type: &str,
    internal: Option<&Value>,
) -> Result<UnsignedRelease, String> {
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
    let w = ArtifactWriter::new(template, wf).map_err(|e| format!(".nvx: {e}"))?;
    let digest = w.artifact_digest().to_string();
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("artifact digest form {digest:?}"))?;
    let prov = provenance(
        name,
        hex,
        &w.manifest().build.source_revision,
        ids,
        build_type,
        internal,
    )?;
    let mut nvx = Vec::new();
    w.write_to(&mut nvx, &[])
        .map_err(|e| format!(".nvx: {e}"))?;
    let request = json!({
        "schema": REQUEST_SCHEMA,
        "artifact": name,
        "artifact_digest": digest,
        "manifest": crate::dsse::b64_encode(w.manifest_bytes()),
        "provenance": crate::dsse::b64_encode(&prov),
    });
    let request =
        serde_json::to_string_pretty(&request).map_err(|e| format!("signing request: {e}"))?;
    Ok(UnsignedRelease {
        nvx,
        request: request.into_bytes(),
        artifact_digest: digest,
    })
}
