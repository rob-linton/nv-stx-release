//! `GET /v1/system/plugin-packages/staged/{artifact_digest}` (`system.plugin_packages.staged.get`, EX-D0-04 step 6
//! "inspect schema", DEV-0-REAL-FOUNDATION WP task 4 "static PCFG descriptor inspection"): a staged, verified
//! artifact's identity and its configuration descriptor ([`StagedPackageView`]), read before configure or install.
//!
//! - **Who.** An unrestricted `node.admin` session on `agent.mgmt` (the staged removal's own gate, SEAM-14
//!   INV-AUZ-13). The row is not channel-delegable: the console channel answers it as any undelegated row.
//! - **Order.** The role, then the packages store (none is 503 `ERR_DEPENDENCY_UNAVAILABLE`, never an empty answer),
//!   then the digest: an unknown, removed or malformed digest is the concealed 404 the removal gives (SEAM-17
//!   INV-MGT-09). A development-verified artifact is served whatever the node's mode now: inspection installs nothing.
//! - **What is served.** Every value comes from the kept manifest, whose bytes are re-checked against the artifact
//!   digest before a field is read ([`staged_manifest::read`]), and from the staged tree. `config` is never null:
//!   SEAM-19 §3.14 makes it required, and a configless plugin or provider carries the packed configless descriptor
//!   (`configless: true`, SEAM-16 INV-EXT-45), which is served as it is.
//! - **The re-check.** Before the descriptor is served, under the store's lock (so a removal cannot take the tree
//!   midway): its bytes must match the manifest's `files[]` entry for `config.descriptor_path` (size and SHA-256), and
//!   `config.schema_sha256` must hold for them: for a plugin or provider SEAM-17's admission lint and the
//!   `schema_digest` check against SHA-256(JCS(`scopes`)) that V9 ran at staging (SEAM-16 §3.6), for every other kind
//!   the SHA-256 of the bytes (SEAM-19 §3.14, ruling D2). Any mismatch, a missing or oversized file, or a manifest that
//!   does not read is `ERR_INTERNAL` with a `tracing::error!` naming the artifact and the reason, never a descriptor
//!   byte, and nothing is served.

use std::fs::File;
use std::io::Read;
use std::str::FromStr;

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{ErrorCode, err};
use nv_stx_mgmt_api::package::{ReleaseIdentity, StagedConfig, StagedPackageView};
use nv_stx_mgmt_api::pcfg::{self, MAX_DESCRIPTOR_BYTES};
use nv_stx_package::ArtifactManifest;
use nv_stx_types::{ArtifactDigest, ArtifactKind};

use super::{PackageHost, hex, open_staged_file, staged_manifest};
use crate::mgmt::local::{ClaimHost, Refusal};
use crate::mgmt::session::Answer;

/// The route on `agent.mgmt`: an unrestricted `node.admin` session, then the packages store, then [`PackageHost::
/// staged_view`] for the row's one parameter.
pub(crate) fn get_route(
    params: &[(&str, &str)],
    session: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    // SEAM-17 INV-MGT-34: no packages store is an error, never a silent success
    let Some(p) = host.packages.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let text = match params {
        [("artifact_digest", t)] => *t,
        _ => "",
    };
    match p.staged_view(text) {
        Ok(view) => serde_json::to_vec(&view).map_or_else(
            |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
            |b| Answer::Json(200, b),
        ),
        Err(code) => Answer::Refused(Refusal::problem(code)),
    }
}

impl PackageHost {
    /// The view of the staged artifact `text` names (module doc).
    ///
    /// # Errors
    /// `ERR_CONCEALED_NOT_FOUND` for an unknown, removed or malformed digest; `ERR_INTERNAL` when the kept manifest or
    /// the descriptor fails its re-check.
    pub(crate) fn staged_view(&self, text: &str) -> Result<StagedPackageView, ErrorCode> {
        // SEAM-17 INV-MGT-09: a malformed digest is the same concealed 404 as an unknown one
        let digest = ArtifactDigest::from_str(text)
            .ok()
            .filter(|d| d.to_string() == text)
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        // held until the view is built: the removal renames the tree under the same lock
        let inner = self.lock();
        let rec = inner
            .staged
            .get(&digest.0)
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        // tracing only names the artifact and the reason, never a descriptor or manifest byte
        let fail = |reason: &str| {
            tracing::error!(f.artifact = %digest, f.reason = reason, "staged inspection: not served");
            err::ERR_INTERNAL
        };
        let bytes = staged_manifest::read(&self.staged, &digest)
            .map_err(|e| fail(&format!("the kept manifest: {e:?}")))?;
        let m: ArtifactManifest =
            serde_json::from_slice(&bytes).map_err(|_| fail("the kept manifest does not parse"))?;
        if m.artifact_kind != rec.kind {
            return Err(fail("the kept manifest's kind is not the record's"));
        }
        let descriptor = self.checked_descriptor(&digest, &m).map_err(fail)?;
        Ok(StagedPackageView {
            artifact_digest: digest,
            artifact_kind: m.artifact_kind,
            release: ReleaseIdentity {
                package_id: m.name,
                release_id: m.release_id,
                version: m.version,
            },
            config: StagedConfig {
                descriptor_path: m.config.descriptor_path,
                schema_sha256: m.config.schema_sha256,
                descriptor,
            },
        })
    }

    /// The descriptor at `m.config.descriptor_path` in `digest`'s staged tree, parsed, once its bytes match their
    /// `files[]` entry and `config.schema_sha256` (module doc, "The re-check"); else why not.
    fn checked_descriptor(
        &self,
        digest: &ArtifactDigest,
        m: &ArtifactManifest,
    ) -> Result<serde_json::Value, &'static str> {
        let path = &m.config.descriptor_path;
        let entry = m
            .files
            .iter()
            .find(|f| f.path == *path)
            .ok_or("no files[] entry names the descriptor")?;
        let limit = u64::try_from(MAX_DESCRIPTOR_BYTES).unwrap_or(u64::MAX);
        if entry.size > limit {
            return Err("the descriptor is larger than the descriptor bound");
        }
        let f = open_staged_file(&self.staged.join(digest.to_string()), path)
            .map_err(|_| "the descriptor file does not open")?;
        let mut bytes = Vec::new();
        File::take(f, limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| "the descriptor file does not read")?;
        // the bytes the verifier checked against files[] (SEAM-19 §3.15), and so against the artifact digest
        if u64::try_from(bytes.len()).ok() != Some(entry.size)
            || hex(&nv_stx_package::sha256(&bytes)) != entry.sha256
        {
            return Err("the descriptor's bytes are not its files[] entry's");
        }
        if matches!(
            m.artifact_kind,
            ArtifactKind::Plugin | ArtifactKind::Provider
        ) {
            // SEAM-16 INV-EXT-08: V9 again, the admission lint, then
            // schema_digest == schema_sha256 == SHA-256(JCS(scopes))
            let v = nv_stx_package::json::parse_strict(&bytes, false)
                .map_err(|_| "the packed descriptor is not I-JSON")?;
            pcfg::admit_packed_descriptor(
                bytes.len(),
                &v,
                &m.name,
                &m.config.schema_sha256,
                |scopes| {
                    nv_stx_package::json::jcs(scopes)
                        .ok()
                        .map(|c| nv_stx_package::sha256(&c))
                },
            )
            .map_err(|_| "the packed descriptor fails its admission check")?;
            Ok(v)
        } else {
            // any other kind's schema_sha256 is the SHA-256 of the file's bytes (SEAM-19 §3.14, ruling D2)
            if hex(&nv_stx_package::sha256(&bytes)) != m.config.schema_sha256 {
                return Err("schema_sha256 is not the SHA-256 of the descriptor's bytes");
            }
            serde_json::from_slice(&bytes).map_err(|_| "the descriptor is not JSON")
        }
    }

    /// Test door (the router's coverage test, `ct_mgt_35`): serves a production `core` record of `digest` owned by
    /// `owner`, with no tree and no kept manifest, so the route reaches its re-check and answers 500.
    #[cfg(test)]
    pub(crate) fn serve_record_without_tree_for_test(
        &self,
        digest: ArtifactDigest,
        owner: nv_stx_types::id::PrincipalId,
    ) {
        use nv_stx_config::staged_artifact::{
            Mode, PlatformFact, ProvenanceCode, SignatureCode, StagedArtifactRecord, StagedState,
        };
        let rec = StagedArtifactRecord {
            artifact: digest.0,
            kind: ArtifactKind::Core,
            name: "nv-stx-fixture".to_owned(),
            version: "0.3.0".to_owned(),
            mode: Mode::Production,
            development_epoch: None,
            signature_status: SignatureCode::Verified,
            provenance_status: ProvenanceCode::Verified,
            signers: Vec::new(),
            builder: None,
            trust_generation: 1,
            trust_timestamp_sequence: None,
            platform_match: vec![PlatformFact::Triple],
            verified_at_journal_seq: 1,
            verifier_version: "test".to_owned(),
            staged_state: StagedState::Staged,
            upload_id: nv_stx_types::id::PackageUploadId::from_bytes([1; 16])
                .unwrap_or_else(|_| unreachable!()),
            owner,
            release_id: "fixture-0.3.0".to_owned(),
            removal: None,
        };
        self.lock().staged.insert(digest.0, rec);
    }
}
