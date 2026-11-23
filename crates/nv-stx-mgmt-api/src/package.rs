//! Package upload sessions (SEAM-17 §3.14.2): the wire types of `/v1/system/plugin-packages/uploads` (WP-D0-07 S1.7
//! PR-1).
//!
//! Interim against the §3.14.2 sketch (seam notes in the PR body): the session carries `upload_id` instead of a
//! flattened `ResourceMeta`, and has no `bound_to` yet (the binding is the reserving principal, kept by the host).
//! `failure` is the inspectable outcome of a failed verification. `ReleaseIdentity.package_id` is the manifest's
//! `name`.
//!
//! S1.7 PR-3 adds the pure client half: [`UploadClient`] (the request bytes), [`missing_chunks`] (the resume plan from
//! the server's `received`) and the idempotency keys derived from the artifact digest, size and stream hash, shared by `nv-stxctl plugins upload` and the
//! agent's router tests.

use nv_stx_types::id::PackageUploadId;
use nv_stx_types::{ArtifactDigest, ArtifactKind};
use serde::{Deserialize, Serialize};

use crate::health::{RequestError, request_head};
use crate::meta::Rfc3339Millis;

/// The uploads collection (SEAM-17 §3.14.2).
pub const UPLOADS_PATH: &str = "/v1/system/plugin-packages/uploads";
/// The staged artifacts (S2.2 task 5c): `DELETE …/staged/{artifact_digest}` removes one no installation references;
/// `GET …/staged/{artifact_digest}` inspects one ([`StagedPackageView`], EX-D0-04).
pub const STAGED_PATH: &str = "/v1/system/plugin-packages/staged";
/// The chunk digest header: the lowercase hex SHA-256 of the chunk's bytes.
pub const CHUNK_SHA256_HEADER: &str = "nv-stx-chunk-sha256";
/// The largest `total_size` (SEAM-17 §3.14.2, §3.27).
pub const MAX_TOTAL_SIZE: u64 = 2 * 1024 * 1024 * 1024;
/// The expiry when the reservation names none.
pub const DEFAULT_EXPIRES_IN_S: u32 = 86_400;
/// The longest expiry a reservation may ask for.
pub const MAX_EXPIRES_IN_S: u32 = 604_800;

/// The immutable release identity a session is bound to; completion checks it against the verified manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseIdentity {
    /// The manifest's `name`.
    pub package_id: String,
    /// The manifest's `release_id`.
    pub release_id: String,
    /// The manifest's `version`.
    pub version: String,
}

/// `POST .../uploads` body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadReservation {
    /// Immutable for the session (OD-MGT-05).
    pub artifact_kind: ArtifactKind,
    pub release: ReleaseIdentity,
    /// SEAM-19's `artifact_digest` of the artifact the client will send.
    pub expected_digest: ArtifactDigest,
    /// Bytes, at most [`MAX_TOTAL_SIZE`].
    pub total_size: u64,
    /// Default [`DEFAULT_EXPIRES_IN_S`], at most [`MAX_EXPIRES_IN_S`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_s: Option<u32>,
}

/// SEAM-17 §3.14.2 session states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadState {
    Open,
    Completing,
    Verified,
    Failed,
    Aborted,
    Expired,
}

/// A received byte range, `start` inclusive, `end` exclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

/// The verified artifact (state `verified`): staged inert, nothing installed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationResult {
    pub artifact_digest: ArtifactDigest,
    /// `verified`, or `not_required_development`.
    pub signature_status: String,
    /// `verified` or `unverified`.
    pub provenance_status: String,
    /// The inventory SEAM-19 §3.15 step 6 checked the artifact's `abi` keys against: `platform_release`, the host ABIs
    /// the nv-stx release defines (staging is inert; nv-stx ruling R2, ADMIN §5.2 L196, L200). Installation re-checks
    /// against the installed host. Served only, derived from the staging policy; never in the `0x8030` record.
    pub abi_basis: String,
}

/// Why verification failed (state `failed`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadFailure {
    /// The registered SEAM-19 code, e.g. `DEP_SIGNATURE_REQUIRED`.
    pub code: String,
    /// The SEAM-19 §3.15 step that refused, when the code has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u8>,
    /// Operator-facing detail: paths and field names only, never key material.
    pub detail: String,
}

/// `GET .../uploads/{upload_id}` (and the reserve, chunk and complete answers).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadSession {
    /// `pu_…` (SEAM-02 0x004E).
    pub upload_id: String,
    pub reservation: UploadReservation,
    pub state: UploadState,
    /// Merged, digest-checked ranges, ascending.
    pub received: Vec<ByteRange>,
    pub max_chunk_bytes: u32,
    pub expires_at: Rfc3339Millis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<UploadFailure>,
    /// The `upload_complete` operation (S1.6 S6-R16), once the session has been completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<nv_stx_types::id::OperationId>,
}

/// `GET /v1/system/plugin-packages/staged/{artifact_digest}` (`system.plugin_packages.staged.get`, EX-D0-04 step 6
/// "inspect schema"): a staged, verified artifact's identity and its configuration descriptor, read before configure
/// or install. Every value comes from the kept manifest (the bytes the artifact digest hashes) and the staged tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedPackageView {
    pub artifact_digest: ArtifactDigest,
    pub artifact_kind: ArtifactKind,
    /// The manifest's `name`, `release_id` and `version`.
    pub release: ReleaseIdentity,
    /// Never absent: SEAM-19 §3.14 makes `config` required, and a configless plugin or provider carries the packed
    /// configless descriptor (`configless: true`, SEAM-16 INV-EXT-45).
    pub config: StagedConfig,
}

/// The manifest's `config` and the descriptor it names, re-checked before it is served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedConfig {
    /// The manifest's `config.descriptor_path`, relative to the package root.
    pub descriptor_path: String,
    /// The manifest's `config.schema_sha256`, bare lowercase hex: for a plugin or provider the packed descriptor's
    /// `schema_digest`, the SHA-256 of JCS(`scopes`) (SEAM-16 V9); for any other kind the SHA-256 of the file's bytes
    /// (SEAM-19 §3.14, ruling D2).
    pub schema_sha256: String,
    /// The descriptor file, parsed as JSON.
    pub descriptor: serde_json::Value,
}

/// The requests an upload client sends (S1.7 PR-3; one definition for `nv-stxctl plugins upload` and the agent's router
/// tests, as [`crate::health::get_request`] is for `health show`). Pure: the bytes only, no I/O. Every request carries
/// `Connection: close`, so each one goes on its own connection.
#[derive(Clone, Copy, Debug)]
pub struct UploadClient<'a> {
    /// The `Host` header value.
    pub host_header: &'a str,
    /// The session's access token, sent as `Authorization: Bearer`.
    pub bearer: Option<&'a str>,
    /// The `User-Agent` header value.
    pub user_agent: &'a str,
}

impl UploadClient<'_> {
    fn head(
        &self,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
    ) -> Result<String, RequestError> {
        request_head(
            method,
            path,
            self.host_header,
            self.bearer,
            self.user_agent,
            extra,
        )
    }

    /// `POST` [`UPLOADS_PATH`] with the reservation's JSON text `body`, under `idempotency_key`; the body follows the
    /// head in the returned bytes.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed key.
    pub fn reserve(&self, idempotency_key: &str, body: &str) -> Result<String, RequestError> {
        let key = idempotency(idempotency_key)?;
        let len = body.len().to_string();
        let head = self.head(
            "POST",
            UPLOADS_PATH,
            &[
                ("Idempotency-Key", key),
                ("Content-Type", "application/json"),
                ("Content-Length", &len),
            ],
        )?;
        Ok(head + body)
    }

    /// The head of `PUT .../{upload_id}/chunks/{offset}` for a chunk of `len` bytes whose SHA-256 is `chunk_sha256`;
    /// the caller sends the chunk's bytes after it.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed upload ID.
    pub fn chunk_head(
        &self,
        upload_id: &str,
        offset: u64,
        chunk_sha256: &[u8; 32],
        len: u64,
    ) -> Result<String, RequestError> {
        let path = format!("{}/chunks/{offset}", session_path(upload_id)?);
        let (digest, len) = (hex(chunk_sha256), len.to_string());
        self.head(
            "PUT",
            &path,
            &[
                (CHUNK_SHA256_HEADER, &digest),
                ("Content-Type", "application/octet-stream"),
                ("Content-Length", &len),
            ],
        )
    }

    /// `GET .../{upload_id}`.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed upload ID.
    pub fn session(&self, upload_id: &str) -> Result<String, RequestError> {
        self.head("GET", &session_path(upload_id)?, &[])
    }

    /// `POST .../{upload_id}/complete` under `idempotency_key`, with an empty body.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, a malformed upload ID or key.
    pub fn complete(&self, upload_id: &str, idempotency_key: &str) -> Result<String, RequestError> {
        let path = format!("{}/complete", session_path(upload_id)?);
        let key = idempotency(idempotency_key)?;
        self.head(
            "POST",
            &path,
            &[("Idempotency-Key", key), ("Content-Length", "0")],
        )
    }

    /// `DELETE .../{upload_id}`, with an empty body.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed upload ID.
    pub fn delete(&self, upload_id: &str) -> Result<String, RequestError> {
        self.head(
            "DELETE",
            &session_path(upload_id)?,
            &[("Content-Length", "0")],
        )
    }

    /// The head of `PUT /v1/system/trust` (`system.trust.update`, S1.6 S6-R26) for a policy body of `len` bytes,
    /// under `If-Match: "<generation>"` and `idempotency_key`, with `timestamp` (the trust timestamp envelope, already
    /// unpadded base64url) in [`crate::trust::TRUST_TIMESTAMP_HEADER`] when given; the caller sends the policy file's
    /// exact bytes after it.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed key.
    pub fn trust_update_head(
        &self,
        generation: u64,
        idempotency_key: &str,
        timestamp: Option<&str>,
        len: usize,
    ) -> Result<String, RequestError> {
        let key = idempotency(idempotency_key)?;
        let (tag, len) = (format!("\"{generation}\""), len.to_string());
        let mut headers = vec![("If-Match", tag.as_str()), ("Idempotency-Key", key)];
        if let Some(t) = timestamp {
            headers.push((crate::trust::TRUST_TIMESTAMP_HEADER, t));
        }
        headers.extend([
            ("Content-Type", "application/json"),
            ("Content-Length", len.as_str()),
        ]);
        self.head("PUT", crate::trust::TRUST_PATH, &headers)
    }

    /// The head of `POST /v1/system/plugin-installations` (`system.plugin_installations.create`, S1.7 PR-2) with a
    /// JSON body (an `InstallationCreate`) of `len` bytes, under `idempotency_key`; the body follows it.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed key.
    pub fn install_head(&self, idempotency_key: &str, len: usize) -> Result<String, RequestError> {
        let key = idempotency(idempotency_key)?;
        let len = len.to_string();
        self.head(
            "POST",
            crate::installation::INSTALLATIONS_PATH,
            &[
                ("Idempotency-Key", key),
                ("Content-Type", "application/json"),
                ("Content-Length", &len),
            ],
        )
    }

    /// The head of `POST /v1/system/service-upgrades` (`system.service_upgrades.create`, S2.2 task 7b) with a JSON
    /// body (a [`crate::service_upgrade::ServiceUpgradePlanRequest`]) of `len` bytes, under `idempotency_key`; the
    /// body follows it.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed key.
    pub fn service_upgrade_plan_head(
        &self,
        idempotency_key: &str,
        len: usize,
    ) -> Result<String, RequestError> {
        let key = idempotency(idempotency_key)?;
        let len = len.to_string();
        self.head(
            "POST",
            crate::service_upgrade::SERVICE_UPGRADES_PATH,
            &[
                ("Idempotency-Key", key),
                ("Content-Type", "application/json"),
                ("Content-Length", &len),
            ],
        )
    }

    /// The head of `POST /v1/system/console-bindings` (`system.console_bindings.create`, WP-D1-16 task 1) with a JSON
    /// body (a [`crate::console::RegisterConsoleRequest`]) of `len` bytes, under `idempotency_key`; the body follows it.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed key.
    pub fn console_register_head(
        &self,
        idempotency_key: &str,
        len: usize,
    ) -> Result<String, RequestError> {
        let key = idempotency(idempotency_key)?;
        let len = len.to_string();
        self.head(
            "POST",
            crate::console::CONSOLE_BINDINGS_PATH,
            &[
                ("Idempotency-Key", key),
                ("Content-Type", "application/json"),
                ("Content-Length", &len),
            ],
        )
    }

    /// `POST /v1/system/service-upgrades/{upgrade_id}/start` (`system.service_upgrades.start`, S2.2 task 7b) under
    /// `idempotency_key`, no body.
    ///
    /// # Errors
    /// [`RequestError::UploadId`] for anything but the canonical SEAM-02 `op_…` text (nothing else reaches the request
    /// line), and the head's errors.
    pub fn service_upgrade_start(
        &self,
        upgrade_id: &str,
        idempotency_key: &str,
    ) -> Result<String, RequestError> {
        nv_stx_types::id::OperationId::parse_text(upgrade_id)
            .map_err(|_| RequestError::UploadId)?;
        let key = idempotency(idempotency_key)?;
        self.head(
            "POST",
            &format!(
                "{}/{upgrade_id}/start",
                crate::service_upgrade::SERVICE_UPGRADES_PATH
            ),
            &[("Idempotency-Key", key), ("Content-Length", "0")],
        )
    }

    /// The head of `POST /v1/system/upgrades` (`system.upgrades.create`, S2.3) with a JSON body (a
    /// [`crate::upgrade::UpgradePlanRequest`]) of `len` bytes, under `idempotency_key`; the body follows it.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed key.
    pub fn core_upgrade_plan_head(
        &self,
        idempotency_key: &str,
        len: usize,
    ) -> Result<String, RequestError> {
        let key = idempotency(idempotency_key)?;
        let len = len.to_string();
        self.head(
            "POST",
            crate::upgrade::UPGRADES_PATH,
            &[
                ("Idempotency-Key", key),
                ("Content-Type", "application/json"),
                ("Content-Length", &len),
            ],
        )
    }

    /// `POST /v1/system/upgrades/{upgrade_id}/start` (`system.upgrades.start`, S2.3) under `idempotency_key`, no body.
    ///
    /// # Errors
    /// [`RequestError::UploadId`] for anything but the canonical SEAM-02 `op_…` text (nothing else reaches the request
    /// line), and the head's errors.
    pub fn core_upgrade_start(
        &self,
        upgrade_id: &str,
        idempotency_key: &str,
    ) -> Result<String, RequestError> {
        nv_stx_types::id::OperationId::parse_text(upgrade_id)
            .map_err(|_| RequestError::UploadId)?;
        let key = idempotency(idempotency_key)?;
        self.head(
            "POST",
            &format!("{}/{upgrade_id}/start", crate::upgrade::UPGRADES_PATH),
            &[("Idempotency-Key", key), ("Content-Length", "0")],
        )
    }

    /// The head of `POST /v1/system/accounts` with a JSON body of `len` bytes under `idempotency_key` (S0.7 WP-M0-07
    /// task 7); the body follows it.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed key.
    pub fn account_create_head(
        &self,
        idempotency_key: &str,
        len: usize,
    ) -> Result<String, RequestError> {
        let key = idempotency(idempotency_key)?;
        let len = len.to_string();
        self.head(
            "POST",
            crate::accounts::ACCOUNTS_PATH,
            &[
                ("Idempotency-Key", key),
                ("Content-Type", "application/json"),
                ("Content-Length", &len),
            ],
        )
    }

    /// `POST /v1/system/accounts/{principal_id}/disable` under `idempotency_key`, no body (S0.7 WP-M0-07 task 7).
    ///
    /// # Errors
    /// [`RequestError::UploadId`] for anything but the canonical SEAM-02 `pr_…` text (nothing else reaches the request
    /// line), and the head's errors.
    pub fn account_disable(
        &self,
        principal_id: &str,
        idempotency_key: &str,
    ) -> Result<String, RequestError> {
        nv_stx_types::id::PrincipalId::parse_text(principal_id)
            .map_err(|_| RequestError::UploadId)?;
        let key = idempotency(idempotency_key)?;
        self.head(
            "POST",
            &crate::accounts::disable_path(principal_id),
            &[("Idempotency-Key", key), ("Content-Length", "0")],
        )
    }

    /// The head of `POST /v1/search` with a JSON body of `len` bytes (S4.2 c); the body follows it.
    ///
    /// # Errors
    /// A [`RequestError`] when the host or the bearer cannot be put in a request head.
    pub fn search_head(&self, len: usize) -> Result<String, RequestError> {
        let len = len.to_string();
        self.head(
            "POST",
            crate::search::SEARCH_PATH,
            &[
                ("Content-Type", "application/json"),
                ("Content-Length", &len),
            ],
        )
    }

    /// The head of `POST /v1/namespaces/{namespace_id}/jobs` (`namespaces.jobs.create`, S3.9 slice 5) with a JSON body
    /// (a [`crate::jobs::JobCreate`]) of `len` bytes, under `idempotency_key`; the body follows it. `namespace_id` is a
    /// checked SEAM-02 ID text.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed key.
    pub fn job_create_head(
        &self,
        namespace_id: &str,
        idempotency_key: &str,
        len: usize,
    ) -> Result<String, RequestError> {
        let key = idempotency(idempotency_key)?;
        let len = len.to_string();
        self.head(
            "POST",
            &crate::jobs::jobs_target(namespace_id),
            &[
                ("Idempotency-Key", key),
                ("Content-Type", "application/json"),
                ("Content-Length", &len),
            ],
        )
    }

    /// The head of `POST /v1/system/kms/unseal-shares` (`system.kms.unseal_shares.create`, WP-D3-14 task 5) with a
    /// share body of `len` bytes (`application/octet-stream`); the share follows it, sent by the caller from its own
    /// zeroizing buffer, so this head never holds a share byte. No Idempotency-Key: the row's is not applicable.
    ///
    /// # Errors
    /// A [`RequestError`] when the host or the bearer cannot be put in a request head.
    pub fn unseal_share_head(&self, len: usize) -> Result<String, RequestError> {
        let len = len.to_string();
        self.head(
            "POST",
            crate::kms::UNSEAL_SHARES_PATH,
            &[
                ("Content-Type", crate::kms::SHARE_CONTENT_TYPE),
                ("Content-Length", &len),
            ],
        )
    }

    /// The head of `POST /v1/system/support-bundles` (owner ruling G2-R4) with an empty body: no Idempotency-Key, since
    /// the bundle changes no state.
    ///
    /// # Errors
    /// A [`RequestError`] when the host or the bearer cannot be put in a request head.
    pub fn support_bundle_head(&self) -> Result<String, RequestError> {
        self.head(
            "POST",
            crate::support_bundle::SUPPORT_BUNDLES_PATH,
            &[("Content-Length", "0")],
        )
    }

    /// The head of `POST /v1/system/observability/config/validate` (WP-D3-22 task 3) with a JSON body of `len` bytes;
    /// the candidate document follows it.
    ///
    /// # Errors
    /// A [`RequestError`] when the host or the bearer cannot be put in a request head.
    pub fn observability_validate_head(&self, len: usize) -> Result<String, RequestError> {
        let len = len.to_string();
        self.head(
            "POST",
            crate::observability::VALIDATE_PATH,
            &[
                ("Content-Type", "application/json"),
                ("Content-Length", &len),
            ],
        )
    }

    /// The head of `PUT /v1/system/observability/config` (S4.22 S1) with a JSON body of `len` bytes, under
    /// `Idempotency-Key` and, when `generation` is given, `If-Match: "<generation>"`; the document follows it. Without
    /// a generation no `If-Match` is sent: the node accepts that only while no configuration is stored (428 after).
    ///
    /// # Errors
    /// [`RequestError::IdempotencyKey`] for a key the SEAM-20 §3.14 validator refuses; a [`RequestError`] when the host
    /// or the bearer cannot be put in a request head.
    pub fn observability_apply_head(
        &self,
        generation: Option<u64>,
        idempotency_key: &str,
        len: usize,
    ) -> Result<String, RequestError> {
        let key = idempotency(idempotency_key)?;
        let len = len.to_string();
        let tag = generation.map(|g| format!("\"{g}\""));
        let mut headers = Vec::with_capacity(4);
        if let Some(t) = &tag {
            headers.push(("If-Match", t.as_str()));
        }
        headers.extend([
            ("Idempotency-Key", key),
            ("Content-Type", "application/json"),
            ("Content-Length", len.as_str()),
        ]);
        self.head("PUT", crate::observability::CONFIG_PATH, &headers)
    }

    /// The head of `PUT /v1/system/config/webhook-files/{name}` (CP-001 / S4.23 T2 (b) P1) with a JSON body of `len`
    /// bytes under `Idempotency-Key`; the `WebhookFilePut` document follows it. No `If-Match`: the route has none.
    ///
    /// # Errors
    /// [`RequestError::IdempotencyKey`] for a key the SEAM-20 §3.14 validator refuses; a [`RequestError`] when the host
    /// or the bearer cannot be put in a request head. The caller checks `name` with
    /// [`crate::webhook_files::name_ok`] first (a name outside the grammar is the host's tokens only, and the node
    /// refuses it, but a client never sends one).
    pub fn webhook_file_put_head(
        &self,
        name: &str,
        idempotency_key: &str,
        len: usize,
    ) -> Result<String, RequestError> {
        let key = idempotency(idempotency_key)?;
        // a name outside the grammar (a space, a CR) could end the request line: such a name gets the host error,
        // never a head
        if !crate::webhook_files::name_ok(name) {
            return Err(RequestError::Host);
        }
        let len = len.to_string();
        let path = format!("{}{name}", crate::webhook_files::PATH_PREFIX);
        self.head(
            "PUT",
            &path,
            &[
                ("Idempotency-Key", key),
                ("Content-Type", "application/json"),
                ("Content-Length", len.as_str()),
            ],
        )
    }

    /// The head of `POST /v1/system/config/apply` (S1.6 part 3) with a JSON body of `len` bytes, under
    /// `Idempotency-Key` and `If-Match: "<generation>"`; the desired-config document follows it. The route always needs
    /// `If-Match`: the current desired generation, `"0"` before the first apply (428 without one, 412 when stale).
    ///
    /// # Errors
    /// [`RequestError::IdempotencyKey`] for a key the SEAM-20 §3.14 validator refuses; a [`RequestError`] when the host
    /// or the bearer cannot be put in a request head.
    pub fn config_apply_head(
        &self,
        generation: u64,
        idempotency_key: &str,
        len: usize,
    ) -> Result<String, RequestError> {
        let key = idempotency(idempotency_key)?;
        let len = len.to_string();
        let tag = format!("\"{generation}\"");
        self.head(
            "POST",
            crate::config::APPLY_PATH,
            &[
                ("If-Match", tag.as_str()),
                ("Idempotency-Key", key),
                ("Content-Type", "application/json"),
                ("Content-Length", len.as_str()),
            ],
        )
    }

    /// The head of `POST /v1/system/config/validate` (S1.6 task 5) with a JSON body of `len` bytes; the candidate
    /// desired-config document follows it. No `If-Match` and no `Idempotency-Key`: the route has no side effect.
    ///
    /// # Errors
    /// A [`RequestError`] when the host or the bearer cannot be put in a request head.
    pub fn config_validate_head(&self, len: usize) -> Result<String, RequestError> {
        let len = len.to_string();
        self.head(
            "POST",
            crate::config::VALIDATE_PATH,
            &[
                ("Content-Type", "application/json"),
                ("Content-Length", &len),
            ],
        )
    }

    /// One registry route's request head (S2.14, `nv-stxctl api call`): `method` on `path` (the route's template with
    /// its parameters already filled in by the caller), with `If-Match: "<generation>"` when `generation` is given,
    /// `Idempotency-Key` when `idempotency_key` is, and a JSON `Content-Length` when `body_len` is. A body follows the
    /// head in the caller's bytes.
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed key.
    pub fn route_head(
        &self,
        method: crate::route::Method,
        path: &str,
        generation: Option<u64>,
        idempotency_key: Option<&str>,
        body_len: Option<usize>,
    ) -> Result<String, RequestError> {
        let tag = generation.map(|g| format!("\"{g}\""));
        self.route_head_tagged(method, path, tag.as_deref(), idempotency_key, body_len)
    }

    /// [`Self::route_head`] with the `If-Match` value given whole, quotes included (S2.19 slice 9: an installation's
    /// revision ETag `"r<n>"`, [`crate::meta::Revision::etag`]).
    ///
    /// # Errors
    /// [`RequestError`] for a header value that could inject a header, or a malformed key.
    pub fn route_head_tagged(
        &self,
        method: crate::route::Method,
        path: &str,
        if_match: Option<&str>,
        idempotency_key: Option<&str>,
        body_len: Option<usize>,
    ) -> Result<String, RequestError> {
        let key = idempotency_key.map(idempotency).transpose()?;
        let len = body_len.map(|n| n.to_string());
        let mut headers = Vec::with_capacity(4);
        if let Some(t) = if_match {
            headers.push(("If-Match", t));
        }
        if let Some(k) = key {
            headers.push(("Idempotency-Key", k));
        }
        if let Some(n) = &len {
            headers.extend([
                ("Content-Type", "application/json"),
                ("Content-Length", n.as_str()),
            ]);
        }
        self.head(method.as_str(), path, &headers)
    }
}

/// `UPLOADS_PATH/{upload_id}`, for the canonical SEAM-02 text of a `PackageUploadId` only (nothing else reaches a
/// request line).
fn session_path(upload_id: &str) -> Result<String, RequestError> {
    PackageUploadId::parse_text(upload_id).map_err(|_| RequestError::UploadId)?;
    Ok(format!("{UPLOADS_PATH}/{upload_id}"))
}

/// A SEAM-20 §3.14 `Idempotency-Key`: 16-128 bytes of `[A-Za-z0-9._~-]` (the one validator `nv-stxctl` checks a key
/// argument with).
///
/// # Errors
/// [`RequestError::IdempotencyKey`] for any other key.
pub fn idempotency(key: &str) -> Result<&str, RequestError> {
    let ok = (16..=128).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'));
    ok.then_some(key).ok_or(RequestError::IdempotencyKey)
}

/// Lowercase hex.
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 0x0f])
        .filter_map(|n| char::from_digit(u32::from(n), 16))
        .collect()
}

/// What one upload's `Idempotency-Key`s are derived from: the artifact `digest`, the stream's `total_size` and the
/// SHA-256 of the whole stream (`stream_sha256`, the exact bytes the client sends). The signatures of a `.nvx` sit
/// outside its manifest, so the signed, unsigned and differently signed builds of one release share `digest`; the stream
/// hash is what tells them apart, so a retried run replays only the reservation of these very bytes (S4.26 F1, F2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadBytes<'a> {
    /// SEAM-19's `artifact_digest` (the reservation's `expected_digest`).
    pub digest: &'a ArtifactDigest,
    /// The stream's length in bytes (the reservation's `total_size`).
    pub total_size: u64,
    /// SHA-256 of the whole stream.
    pub stream_sha256: &'a [u8; 32],
}

/// `ik_nvstxctl_<tag>_`, the digest's and the stream hash's first 32 hex digits each, and the decimal size: at most
/// 90 bytes, inside SEAM-20 §3.14's 16-128.
fn upload_key(tag: char, b: &UploadBytes<'_>) -> String {
    format!(
        "ik_nvstxctl_{tag}_{}_{}_{}",
        hex(b.digest.as_bytes().get(..16).unwrap_or_default()),
        hex(b.stream_sha256.get(..16).unwrap_or_default()),
        b.total_size
    )
}

/// The reservation's `Idempotency-Key` for the upload of `b`'s bytes. A retried client run replays the same
/// reservation instead of opening a second session; another stream of the same artifact digest gets its own.
pub fn reserve_idempotency_key(b: &UploadBytes<'_>) -> String {
    upload_key('r', b)
}

/// The completion's `Idempotency-Key` for the upload of `b`'s bytes.
pub fn complete_idempotency_key(b: &UploadBytes<'_>) -> String {
    upload_key('c', b)
}

/// The ranges of `0..total_size` that `received` does not cover, ascending, each at most `max_chunk_bytes` long (a
/// bound of 0 is read as 1). A client plans a resume from the server's `received`, never from its own state.
pub fn missing_chunks(
    total_size: u64,
    received: &[ByteRange],
    max_chunk_bytes: u32,
) -> Vec<ByteRange> {
    let step = u64::from(max_chunk_bytes.max(1));
    let mut have: Vec<ByteRange> = received.to_vec();
    have.sort_by_key(|r| r.start);
    let mut gaps = Vec::new();
    let mut split = |start: u64, end: u64| {
        let mut at = start;
        while at < end {
            let next = at.saturating_add(step).min(end);
            gaps.push(ByteRange {
                start: at,
                end: next,
            });
            at = next;
        }
    };
    let mut at = 0u64;
    for r in have {
        let (start, end) = (r.start.min(total_size), r.end.min(total_size));
        if start > at {
            split(at, start);
        }
        at = at.max(end);
    }
    split(at, total_size);
    gaps
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use serde_json::json;

    fn r(start: u64, end: u64) -> ByteRange {
        ByteRange { start, end }
    }

    #[test]
    fn missing_chunks_are_the_gaps_split_at_the_bound() {
        // empty: the whole artifact, split
        assert_eq!(missing_chunks(10, &[], 4), vec![r(0, 4), r(4, 8), r(8, 10)]);
        // partial: only the gaps, in order, whatever order the ranges came in
        assert_eq!(
            missing_chunks(10, &[r(6, 8), r(2, 4)], 4),
            vec![r(0, 2), r(4, 6), r(8, 10)]
        );
        // full: nothing
        assert!(missing_chunks(10, &[r(0, 10)], 4).is_empty());
        assert!(missing_chunks(0, &[], 4).is_empty());
        // a gap longer than the bound splits exactly at it
        assert_eq!(missing_chunks(9, &[r(0, 1)], 4), vec![r(1, 5), r(5, 9)]);
        // a bound of 0 never loops
        assert_eq!(missing_chunks(2, &[], 0), vec![r(0, 1), r(1, 2)]);
    }

    /// S4.22 S1: the apply head with and without `If-Match`, and a bad key refused before a byte is built.
    #[test]
    fn the_observability_apply_head_is_the_route_bytes() {
        let c = UploadClient {
            host_header: "node:7443",
            bearer: Some("nvx1a_abc"),
            user_agent: "t/1",
        };
        let key = "0123456789abcdef";
        let first = c.observability_apply_head(None, key, 12).unwrap();
        assert!(
            first.starts_with("PUT /v1/system/observability/config HTTP/1.1\r\n"),
            "{first}"
        );
        assert!(!first.to_ascii_lowercase().contains("if-match"), "{first}");
        for h in [
            "Idempotency-Key: 0123456789abcdef\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: 12\r\n",
        ] {
            assert!(first.contains(h), "{h}: {first}");
        }
        assert!(first.ends_with("\r\n\r\n"), "{first}");
        let next = c.observability_apply_head(Some(3), key, 12).unwrap();
        assert!(next.contains("If-Match: \"3\"\r\n"), "{next}");
        assert_eq!(
            c.observability_apply_head(Some(3), "short", 12),
            Err(RequestError::IdempotencyKey)
        );
    }

    #[test]
    fn the_client_requests_are_the_route_bytes() {
        let c = UploadClient {
            host_header: "node:7443",
            bearer: Some("nvx1a_abc"),
            user_agent: "t/1",
        };
        let id = "pu_00000000000000000000000001";
        let body = r#"{"total_size":1}"#;
        let req = c.reserve("ik_nvstxctl_r_0123456789abcdef", body).unwrap();
        assert!(
            req.starts_with("POST /v1/system/plugin-packages/uploads HTTP/1.1\r\n"),
            "{req}"
        );
        assert!(req.contains("\r\nIdempotency-Key: ik_nvstxctl_r_0123456789abcdef\r\n"));
        assert!(req.contains("\r\nContent-Length: 16\r\n"));
        assert!(req.ends_with(&format!("\r\n\r\n{body}")));
        let head = c.chunk_head(id, 5, &[0xab; 32], 3).unwrap();
        assert!(head.starts_with(&format!("PUT {UPLOADS_PATH}/{id}/chunks/5 HTTP/1.1\r\n")));
        assert!(head.contains(&format!("\r\nnv-stx-chunk-sha256: {}\r\n", "ab".repeat(32))));
        assert!(head.contains("\r\nContent-Length: 3\r\n") && head.ends_with("\r\n\r\n"));
        assert!(
            c.session(id)
                .unwrap()
                .starts_with(&format!("GET {UPLOADS_PATH}/{id} HTTP/1.1\r\n"))
        );
        assert!(
            c.complete(id, "ik_complete_0123456789")
                .unwrap()
                .starts_with(&format!("POST {UPLOADS_PATH}/{id}/complete HTTP/1.1\r\n"))
        );
        assert!(
            c.delete(id)
                .unwrap()
                .starts_with(&format!("DELETE {UPLOADS_PATH}/{id} HTTP/1.1\r\n"))
        );
        // refusals: an ID that is not a pu_ text, a key outside SEAM-20's shape, a token that could end the header
        for bad in [
            "",
            "pu_x",
            "bk_00000000000000000000000001",
            "pu_00000000000000000000000001/../x",
            "pu_00000000000000000000000000",
        ] {
            assert_eq!(c.session(bad), Err(RequestError::UploadId), "{bad:?}");
        }
        for bad in ["short", "ik_has space_0123456", &"k".repeat(129)] {
            assert_eq!(
                c.complete(id, bad),
                Err(RequestError::IdempotencyKey),
                "{bad:?}"
            );
        }
        let evil = UploadClient {
            bearer: Some("a\r\nX: 1"),
            ..c
        };
        assert_eq!(evil.delete(id), Err(RequestError::Token));
        let d: ArtifactDigest =
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                .parse()
                .unwrap();
        let stream = [0xa5u8; 32];
        let b = UploadBytes {
            digest: &d,
            total_size: 13312,
            stream_sha256: &stream,
        };
        let r = reserve_idempotency_key(&b);
        assert_eq!(
            r,
            "ik_nvstxctl_r_00112233445566778899aabbccddeeff_a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5_13312"
        );
        assert_eq!(
            complete_idempotency_key(&b),
            "ik_nvstxctl_c_00112233445566778899aabbccddeeff_a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5_13312"
        );
        // S4.26 F1: another stream of the same digest (a differently signed build) has its own key; F2: so has the same
        // digest at another size (the unsigned build); the largest size still gives a valid key
        let other = [0x5au8; 32];
        assert_ne!(
            reserve_idempotency_key(&UploadBytes {
                stream_sha256: &other,
                ..b
            }),
            r
        );
        assert_ne!(
            reserve_idempotency_key(&UploadBytes {
                total_size: 9216,
                ..b
            }),
            r
        );
        let max = reserve_idempotency_key(&UploadBytes {
            total_size: MAX_TOTAL_SIZE,
            ..b
        });
        assert_eq!(idempotency(&max), Ok(max.as_str()));
    }

    const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";

    fn reservation() -> serde_json::Value {
        json!({
            "artifact_kind": "plugin",
            "release": {"package_id": "p", "release_id": "r", "version": "1.0.0"},
            "expected_digest": DIGEST,
            "total_size": 10
        })
    }

    #[test]
    fn mgmt_api_abi_is_pinned_apart_from_the_seam_version() {
        // the value step 6 compares abi.mgmt_api with; a SEAM-17 document bump moves SEAM_VERSION, never this
        assert_eq!(crate::MGMT_API_ABI, "1.0");
    }

    #[test]
    fn reservation_round_trips_and_refuses_unknown_members() {
        let r: UploadReservation = serde_json::from_value(reservation()).unwrap();
        assert_eq!(r.artifact_kind, ArtifactKind::Plugin);
        assert_eq!(r.expires_in_s, None);
        assert_eq!(serde_json::to_value(&r).unwrap(), reservation());
        let mut extra = reservation();
        extra["owner"] = json!("someone");
        assert!(serde_json::from_value::<UploadReservation>(extra).is_err());
        let mut bad = reservation();
        bad["expected_digest"] = json!("sha256:AB");
        assert!(serde_json::from_value::<UploadReservation>(bad).is_err());
        let mut kind = reservation();
        kind["artifact_kind"] = json!("Plugin");
        assert!(serde_json::from_value::<UploadReservation>(kind).is_err());
    }

    #[test]
    fn states_are_snake_case() {
        for (s, t) in [
            (UploadState::Open, "open"),
            (UploadState::Completing, "completing"),
            (UploadState::Verified, "verified"),
            (UploadState::Failed, "failed"),
            (UploadState::Aborted, "aborted"),
            (UploadState::Expired, "expired"),
        ] {
            assert_eq!(serde_json::to_value(s).unwrap(), json!(t));
        }
    }

    /// The staged view's wire form round-trips; an unknown member, a missing `config` or a `null` one is refused.
    #[test]
    fn the_staged_package_view_wire_form() {
        let v = json!({
            "artifact_digest": format!("sha256:{}", "ab".repeat(32)),
            "artifact_kind": "native-dependency",
            "release": {"package_id": "nv-stx-fixture", "release_id": "fixture-0.3.0", "version": "0.3.0"},
            "config": {"descriptor_path": "share/config.schema.json", "schema_sha256": "cd".repeat(32),
                       "descriptor": {"type": "object", "additionalProperties": false}},
        });
        let s: StagedPackageView = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(s.artifact_kind, ArtifactKind::NativeDependency);
        assert_eq!(s.config.descriptor["type"], "object");
        assert_eq!(serde_json::to_value(&s).unwrap(), v);
        for (member, value) in [("owner", Some(json!("x"))), ("config", None)] {
            let mut bad = v.clone();
            match value {
                Some(x) => bad[member] = x,
                None => {
                    bad.as_object_mut().unwrap().remove(member);
                }
            }
            assert!(
                serde_json::from_value::<StagedPackageView>(bad).is_err(),
                "{member}"
            );
        }
        let mut null = v;
        null["config"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<StagedPackageView>(null).is_err());
    }
}
