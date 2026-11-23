//! KMS slice 2e (ii-a2): CP-023's handler for the namespace security-profile update (SEAM-17 route
//! `PATCH /v1/namespaces/{namespace_id}/security-profile`, cluster authority; plan `PLAN-ii-a2.md` piece 3). CP-023 owns
//! the decision: authorization, `If-Match`, the body and the write's shape. The write itself is CP-019's: CP-023 sends
//! the inner `metadata.namespace_security_profile.update` through the agent ([`MetadataForward`]; SEAM-16 host method
//! 0x0101 `metadata.dispatch`), which forwards it to storage over the SCC without adding authority.
//!
//! Order (each refusal forwards nothing, so nothing is committed):
//! 1. The target chain is exactly `[tenant, namespace]`, and the dispatch carries what the agent fills (fields 3, 4, 9
//!    and 14): cluster authority, a principal of that cluster, the route's idempotency binding and the principal state
//!    generation the session was verified at. Anything else is malformed.
//! 2. The principal may update this namespace's profile ([`ProfileAuthorizer`]); a refusal is the authorizer's code.
//!    In production that is [`TenantHomePrecheck`], a cheap pre-check; the owner decision is CP-019's, in the write's
//!    transaction.
//! 3. `If-Match` is present (`ERR_PRECONDITION_REQUIRED`, 428).
//! 4. The body is `{"encryption_default": {"kind": "none"}}` or a selected default, nothing else: an unknown field,
//!    kind or shape is `MGT_FIELD_INVALID`. (S4.10b; the owners' M2 is met: S4.10a writes the bucket's `0xC1` row
//!    with the full creation-time profile) A selected default is `{"kind": "selected", "provider": {"package",
//!    "release", "release_digest"}, "suite": "aes-256-gcm", "suite_version": 1, "key_authority": {"authority",
//!    "custody": {"id", "version"}, "transport": {"id", "version"}}, "security_domain_id"}` (SEAM-02 text forms). The
//!    provider is compared with the release of CP-011 the host links statically: any other is `EXT_PROVIDER_MISSING`,
//!    another suite `ERR_UNSUPPORTED`, a missing or zero security domain `MGT_FIELD_INVALID`, nothing forwarded;
//!    CP-019's writer and storage (against its build) check it again. CP-011 takes no settings: the default carries
//!    none, with their digest (CP-023 sets both itself; a body naming either is `MGT_FIELD_INVALID`). (S4.10b2-2)
//!    `key_authority` is optional and, when present, checked in its text forms: CP-019 binds the default to the
//!    security domain's SecurityDomainRegistration `0xC3` in the write's transaction (no registration
//!    `ERR_FAILED_PREREQUISITE`; a key authority or suite other than the registration's `MGT_FIELD_INVALID` naming the
//!    field; an absent key authority filled from it). CP-023 never reads TiKV, so the binding is CP-019's.
//!    (S4.8 task 3; owner rulings R1-R2, 19 November 2026) An optional `compression_default` names the namespace's
//!    compression default for buckets created afterwards: `{"kind": "none"}`, or `{"kind": "selected", "provider":
//!    {"package", "release", "release_digest"}, "codec": "lz4", "codec_version": 3}` (the SEAM-02 `ProviderRef` and
//!    codec in text form). Absent, the stored one is kept. A selected provider is compared with the one release the
//!    host links statically: any other is `EXT_PROVIDER_MISSING`, another codec of it `ERR_UNSUPPORTED`, nothing
//!    forwarded; CP-019's writer and storage (against its build) check it again. A body selecting both encryption and
//!    compression is `ERR_UNSUPPORTED`, nothing forwarded.
//!    (S4.9 slice 1; owner ruling of nv-stx3, SEAM-17, 22 November 2026) An optional `dedup_default` names the
//!    namespace's dedup default the same way: `{"kind": "none"}`, or `{"kind": "selected", "provider": {...},
//!    "chunking": "fixed-size", "chunking_version": 1}`. Absent, the stored one is kept (INV-MGT-20). Any provider
//!    release but the built-in CP-009 is `EXT_PROVIDER_MISSING`, another chunking version of it `ERR_UNSUPPORTED`, a
//!    malformed one `MGT_FIELD_INVALID`; nothing forwarded. Dedup together with compression or encryption is CP-019's
//!    refusal (`ERR_UNSUPPORTED`), which also sees the stored defaults.
//! 5. The inner request carries the same `request_id`, chain, `If-Match`, deadline and fields 4, 9 and 14 (which the
//!    agent checks byte for byte against the open dispatch), and the default as SEAM-03's own `EncryptionDefaultBody`
//!    encoding (checked by the codec CP-019 decodes with).
//!
//! CP-019's 200 becomes the public view `{"namespace_id", "encryption_default": {"kind"}, "revision"}` (plus
//! `compression_default: {"kind"}` and `dedup_default: {"kind"}` when the request named them) with the ETag (the
//! agent renders it quoted) and CP-019's `audit_ref` unchanged; a 200 without this namespace's T1 audit reference
//! (the audit row CP-019 writes in the same transaction; INV-MGT-12) is `ERR_OUTCOME_UNKNOWN`, never a success; so is
//! CP-019's ambiguous commit (`MD_AMBIGUOUS_COMMIT`, whose `commit` reconcile is operator-only), reconciled by the key
//! fingerprint (#2250 review M1); any other answer (a stale `If-Match`, `ERR_REVISION_CONFLICT`; a concealed
//! namespace) is passed through. A forward that was never sent is
//! `ERR_DEPENDENCY_UNAVAILABLE` (nothing committed, retry); one whose outcome is unknown is `ERR_OUTCOME_UNKNOWN`
//! (effect unknown; the caller retries with the same `If-Match`, and a stale answer then shows the first one landed).

use nv_stx_errors::ErrorCode;
use nv_stx_metadata::records::namespace_security_profile::{
    AES_256_GCM_SUITE_VERSION, COMPRESSION_KIND_NONE, COMPRESSION_KIND_SELECTED,
    CompressionDefaultBody, DEDUP_KIND_NONE, DedupDefaultBody, DefaultsUpdate,
    ENCRYPTION_KIND_NONE, ENCRYPTION_KIND_SELECTED, EncryptionDefaultBody, KeyAuthorityRefBody,
    ProfileRefBody, ProviderRefBody,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind, ScopeRef};
use nv_stx_types::id::{KeyAuthorityId, PackageId, ReleaseId, SecurityDomainId};
use nv_stx_types::principal::{AuthorityScope, PrincipalContext};
use nv_stx_types::profile::{
    BUILTIN_CP009_CHUNKING, BUILTIN_CP009_PROVIDER, BUILTIN_CP010_CODEC, BUILTIN_CP010_PROVIDER,
    BUILTIN_CP011_PROVIDER, BUILTIN_CP011_SETTINGS_DIGEST, CodecSelection, DedupSelection,
    Selection,
};
use nv_stx_types::{ArtifactDigest, ProfileId, ProviderRef, ReprTag};
use serde::Deserialize;

/// The inner operation CP-019 serves for CP-023 (its only allowlist row for this origin).
pub const INNER_OPERATION: &str = "metadata.namespace_security_profile.update";

/// The route's operation (SEAM-17 registry row `PATCH /v1/namespaces/{namespace_id}/security-profile`).
pub const OPERATION: &str = "namespaces.security_profile.update";

/// The namespace a request names, from its `[tenant, namespace]` chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileTarget {
    /// The tenant's 16-byte ID.
    pub tenant: [u8; 16],
    /// The namespace's 16-byte ID.
    pub namespace: [u8; 16],
}

/// Whether `principal` may update `target`'s security profile (SEAM-14 key-admin action on the namespace). The
/// principal is the dispatch's field 4, which the agent filled from the authenticated session (never the body); CP-023
/// asks this before anything else is read or sent.
pub trait ProfileAuthorizer {
    /// `Ok` to proceed; otherwise the code to answer (`AUZ_DENIED`, or a concealed not-found for a namespace the
    /// caller may not see).
    ///
    /// # Errors
    /// The refusal's code.
    fn may_update(
        &self,
        principal: &PrincipalContext,
        target: &ProfileTarget,
    ) -> Result<(), ErrorCode>;
}

/// What became of one forward of the inner request.
#[derive(Debug)]
pub enum Forwarded {
    /// CP-019 answered (any status).
    Answered(DispatchResponse),
    /// It was refused or failed before it reached storage: nothing can have been written.
    NotSent,
    /// It was sent and no answer came: the write may or may not have committed.
    Unknown,
}

/// The agent's host method that carries the inner request to CP-019 (SEAM-16 0x0101 `metadata.dispatch`).
pub trait MetadataForward {
    /// Forwards `inner` once.
    fn forward(&self, inner: &DispatchRequest) -> Forwarded;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateBody {
    encryption_default: DefaultBody,
    /// (S4.8 task 3) Absent: the namespace keeps its compression default (SEAM-17 INV-MGT-20).
    #[serde(default)]
    compression_default: Option<CompressionBody>,
    /// (S4.9 slice 1) Absent: the namespace keeps its dedup default (SEAM-17 INV-MGT-20).
    #[serde(default)]
    dedup_default: Option<DedupBody>,
}

/// (S4.9 slice 1) `{"kind": "none"}`, or `{"kind": "selected", "provider": {...}, "chunking": "fixed-size",
/// "chunking_version": 1}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DedupBody {
    kind: String,
    #[serde(default)]
    provider: Option<ProviderBody>,
    #[serde(default)]
    chunking: Option<String>,
    #[serde(default)]
    chunking_version: Option<u16>,
}

/// The JSON name of each selectable chunking (SEAM-02 §3.11).
const CHUNKING_FIXED_SIZE: &str = "fixed-size";

/// (S4.10b) `{"kind": "none"}`, or `{"kind": "selected", "provider": {...}, "suite": "aes-256-gcm", "suite_version": 1,
/// "key_authority": {...}, "security_domain_id": "sd_..."}`; (S4.10b2-2) `key_authority` optional.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefaultBody {
    kind: String,
    #[serde(default)]
    provider: Option<ProviderBody>,
    #[serde(default)]
    suite: Option<String>,
    #[serde(default)]
    suite_version: Option<u16>,
    #[serde(default)]
    key_authority: Option<KeyAuthorityBody>,
    #[serde(default)]
    security_domain_id: Option<String>,
}

/// (S4.10b) SEAM-02 `KeyAuthorityRef` in its text forms: the `KeyAuthorityId` and the custody and transport profiles.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyAuthorityBody {
    authority: String,
    custody: ProfileRefJson,
    transport: ProfileRefJson,
}

/// (S4.10b) SEAM-02 `ProfileRef`: `[a-z0-9-]{1,63}` and its version.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileRefJson {
    id: String,
    version: u16,
}

/// (S4.8 task 3) `{"kind": "none"}`, or `{"kind": "selected", "provider": {...}, "codec": "lz4", "codec_version": 3}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompressionBody {
    kind: String,
    #[serde(default)]
    provider: Option<ProviderBody>,
    #[serde(default)]
    codec: Option<String>,
    #[serde(default)]
    codec_version: Option<u16>,
}

/// SEAM-02 `ProviderRef` in its text forms, the members of the 0xC0 `ProviderRef` (`EncryptionDefault.provider`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderBody {
    package: String,
    release: String,
    release_digest: String,
}

/// The JSON name of each selectable codec family (SEAM-02 §3.11).
const CODEC_LZ4: &str = "lz4";

/// What the body asks of the namespace's next profile version (`compression` `None`: the body named none, so the
/// stored one is kept).
struct Asked {
    encryption: EncryptionDefaultBody,
    compression: Option<CompressionDefaultBody>,
    /// (S4.9 slice 1) `None`: the body named none, so the stored one is kept.
    dedup: Option<DedupDefaultBody>,
}

/// The SEAM-02 `ProviderRef` of `p`'s text forms; `MGT_FIELD_INVALID` for an ID or digest not in its text form.
fn provider_of(p: &ProviderBody) -> Result<ProviderRef, ErrorCode> {
    use std::str::FromStr;
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    Ok(ProviderRef {
        package: PackageId::from_str(&p.package).map_err(|_| invalid)?,
        release: ReleaseId::from_str(&p.release).map_err(|_| invalid)?,
        release_digest: ArtifactDigest::from_str(&p.release_digest).map_err(|_| invalid)?,
    })
}

/// (S4.9 slice 1; owner ruling of nv-stx3, SEAM-17, 22 November 2026) The dedup default the body names, as SEAM-03's
/// `DedupDefaultBody`.
///
/// # Errors
/// - `MGT_FIELD_INVALID` for anything but the two shapes: an unknown kind, a `none` with selection members, a
///   `selected` missing one, an ID or digest not in its text form, a chunking name not in SEAM-02 §3.11.
/// - `EXT_PROVIDER_MISSING` for any provider release but the one the host links statically: nothing is forwarded.
/// - `ERR_UNSUPPORTED` for another chunking version of that release.
fn dedup_of(d: &DedupBody) -> Result<DedupDefaultBody, ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    match (
        d.kind.as_str(),
        &d.provider,
        &d.chunking,
        d.chunking_version,
    ) {
        ("none", None, None, None) => Ok(DedupDefaultBody::of(&Selection::None)),
        ("selected", Some(p), Some(chunking), Some(version)) => {
            let provider = provider_of(p)?;
            let code = match chunking.as_str() {
                CHUNKING_FIXED_SIZE => nv_stx_types::repr::CHUNKING_FIXED_SIZE,
                _ => return Err(invalid),
            };
            // SEAM-02 INV-DM-43: only a selectable chunking, never a guessed form
            let sel =
                DedupSelection::new(provider, ReprTag { code, version }).map_err(|_| invalid)?;
            // [DESIGN] interim, as for compression: the allowlist is the one release of CP-009 the host links
            // statically; CP-019's writer and storage check it again, storage also against its build
            if sel.provider() != &BUILTIN_CP009_PROVIDER {
                tracing::info!("cp-023: dedup default refused: the provider is not installed");
                return Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING);
            }
            if sel.chunking() != BUILTIN_CP009_CHUNKING {
                return Err(nv_stx_errors::err::ERR_UNSUPPORTED);
            }
            Ok(DedupDefaultBody::of(&Selection::Selected(sel)))
        }
        _ => Err(invalid),
    }
}

/// (S4.8 task 3; owner rulings R1 of nv-stx, SEAM-02, and nv-stx6, SEAM-16, 19 November 2026) The compression default
/// the body names, as SEAM-03's `CompressionDefaultBody`.
///
/// # Errors
/// - `MGT_FIELD_INVALID` for anything but the two shapes: an unknown kind, a `none` with selection members, a
///   `selected` missing one, an ID or digest not in its text form, a codec name not in SEAM-02 §3.11, a version the
///   codec does not define.
/// - `EXT_PROVIDER_MISSING` for any provider release but the one the host links statically: nothing is forwarded.
/// - `ERR_UNSUPPORTED` for another codec of that release.
fn compression_of(c: &CompressionBody) -> Result<CompressionDefaultBody, ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    match (c.kind.as_str(), &c.provider, &c.codec, c.codec_version) {
        ("none", None, None, None) => Ok(CompressionDefaultBody::of(&Selection::None)),
        ("selected", Some(p), Some(codec), Some(version)) => {
            let provider = provider_of(p)?;
            let code = match codec.as_str() {
                CODEC_LZ4 => nv_stx_types::repr::COMPRESSION_LZ4,
                _ => return Err(invalid),
            };
            // SEAM-02 INV-DM-43: a version the codec does not define is refused, never a guessed form
            let sel =
                CodecSelection::new(provider, ReprTag { code, version }).map_err(|_| invalid)?;
            // [DESIGN] interim (owner ruling R2, 19 November 2026): until the namespace's admission set (0xC0 field 11)
            // exists, the allowlist is the one release of CP-010 the host links statically, a reference no package can
            // claim (SEAM-16, nv-stx6's R1); CP-019's writer and storage check it again, storage also against its build
            if sel.provider() != &BUILTIN_CP010_PROVIDER {
                tracing::info!(
                    "cp-023: compression default refused: the provider is not installed"
                );
                return Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING);
            }
            if sel.codec() != BUILTIN_CP010_CODEC {
                return Err(nv_stx_errors::err::ERR_UNSUPPORTED);
            }
            Ok(CompressionDefaultBody::of(&Selection::Selected(sel)))
        }
        _ => Err(invalid),
    }
}

/// The JSON name of the one selectable payload suite (SEAM-02 §3.11 `0x0202`).
const SUITE_AES_256_GCM: &str = "aes-256-gcm";

/// (S4.10b; the owners' M2 met by S4.10a's `0xC1` row) The encryption default the body names, as SEAM-03's
/// `EncryptionDefaultBody`. A selected default names the provider release, the suite and its version, (S4.10b2-2)
/// optionally the key authority (CP-019 binds it to the registration), and the security domain new buckets join;
/// CP-011 takes no settings, so the default carries none, with the digest of the empty settings.
///
/// # Errors
/// - `MGT_FIELD_INVALID` for anything but the two shapes: an unknown kind, a `none` with selection members, a
///   `selected` missing one (the security domain included), an ID, digest or profile not in its text form, a zero ID.
/// - `EXT_PROVIDER_MISSING` for any provider release but the one the host links statically: nothing is forwarded.
/// - `ERR_UNSUPPORTED` for any suite but AES-256-GCM version 1.
fn encryption_of(e: &DefaultBody) -> Result<EncryptionDefaultBody, ErrorCode> {
    use std::str::FromStr;
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    match (
        e.kind.as_str(),
        &e.provider,
        &e.suite,
        e.suite_version,
        &e.key_authority,
        &e.security_domain_id,
    ) {
        ("none", None, None, None, None, None) => Ok(EncryptionDefaultBody {
            kind: ENCRYPTION_KIND_NONE,
            ..EncryptionDefaultBody::default()
        }),
        ("selected", Some(p), Some(suite), Some(version), ka, Some(sd)) => {
            let provider = provider_of(p)?;
            // (S4.10b2-2) optional: CP-019 fills an absent one from the security domain's registration and refuses a
            // present one that differs; a present one is checked in its text forms here
            let key_authority = ka.as_ref().map(key_authority_of).transpose()?;
            // SEAM-02 INV-DM-24: the canonical text form only, never all-zero
            let sd = SecurityDomainId::from_str(sd).map_err(|_| invalid)?;
            // [DESIGN] interim (as compression_of, owner ruling R2): the allowlist is the one release of CP-011 the
            // host links statically; CP-019's writer and storage check it again, storage also against its build
            if provider != BUILTIN_CP011_PROVIDER {
                tracing::info!("cp-023: encryption default refused: the provider is not installed");
                return Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING);
            }
            if suite != SUITE_AES_256_GCM || u32::from(version) != AES_256_GCM_SUITE_VERSION {
                return Err(nv_stx_errors::err::ERR_UNSUPPORTED);
            }
            Ok(EncryptionDefaultBody {
                kind: ENCRYPTION_KIND_SELECTED,
                provider: Some(ProviderRefBody::of(&provider)),
                suite_code: u32::from(nv_stx_types::repr::ENCRYPTION_AES_256_GCM),
                suite_version: AES_256_GCM_SUITE_VERSION,
                settings: Vec::new(),
                settings_digest: BUILTIN_CP011_SETTINGS_DIGEST.to_vec(),
                key_authority,
                security_domain_id: sd.as_bytes().to_vec(),
            })
        }
        _ => Err(invalid),
    }
}

/// (S4.10b2-2) A key authority the body names, in SEAM-02 text forms, as SEAM-03's `KeyAuthorityRefBody`.
///
/// # Errors
/// `MGT_FIELD_INVALID` for an ID or profile not in its text form, or a zero ID.
fn key_authority_of(ka: &KeyAuthorityBody) -> Result<KeyAuthorityRefBody, ErrorCode> {
    use std::str::FromStr;
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let authority = KeyAuthorityId::from_str(&ka.authority).map_err(|_| invalid)?;
    let profile = |r: &ProfileRefJson| {
        ProfileId::from_str(&r.id)
            .map(|id| ProfileRefBody {
                id: id.to_string(),
                version: u32::from(r.version),
            })
            .map_err(|_| invalid)
    };
    Ok(KeyAuthorityRefBody {
        authority: authority.as_bytes().to_vec(),
        custody: Some(profile(&ka.custody)?),
        transport: Some(profile(&ka.transport)?),
    })
}

/// The `[tenant, namespace]` a chain names, or `None` for any other chain.
pub(crate) fn target_of(chain: &[ScopeRef]) -> Option<ProfileTarget> {
    let [t, n] = chain else { return None };
    if t.kind != ScopeKind::Tenant as i32 || n.kind != ScopeKind::Namespace as i32 {
        return None;
    }
    let tenant = <[u8; 16]>::try_from(t.id.as_slice()).ok()?;
    let namespace = <[u8; 16]>::try_from(n.id.as_slice()).ok()?;
    (tenant != [0; 16] && namespace != [0; 16]).then_some(ProfileTarget { tenant, namespace })
}

/// The defaults the body asks for, as SEAM-03's `EncryptionDefaultBody` and (when named) `CompressionDefaultBody`.
///
/// # Errors
/// `MGT_FIELD_INVALID` for anything but the shapes; [`encryption_of`]'s and [`compression_of`]'s refusals;
/// `ERR_UNSUPPORTED` for a body selecting both encryption and compression.
fn default_of(body: &[u8]) -> Result<Asked, ErrorCode> {
    let b: UpdateBody =
        serde_json::from_slice(body).map_err(|_| nv_stx_errors::mgt::MGT_FIELD_INVALID)?;
    let encryption = encryption_of(&b.encryption_default)?;
    let compression = b
        .compression_default
        .as_ref()
        .map(compression_of)
        .transpose()?;
    let dedup = b.dedup_default.as_ref().map(dedup_of).transpose()?;
    // SEAM-05 INV-IO-09: no write path compresses an encrypted bucket's records; CP-019 refuses the stored combination
    if encryption.kind == ENCRYPTION_KIND_SELECTED
        && compression
            .as_ref()
            .is_some_and(|c| c.kind == COMPRESSION_KIND_SELECTED)
    {
        return Err(nv_stx_errors::err::ERR_UNSUPPORTED);
    }
    Ok(Asked {
        encryption,
        compression,
        dedup,
    })
}

/// A problem document for `code`, or a bare 500 if the registry cannot render one (logged; never a success).
pub(crate) fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id).unwrap_or_else(|| {
        tracing::error!(code = %code, "cp-023: a refusal rendered no problem document");
        DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    })
}

/// An answer whose write may have committed (SEAM-20 INV-ERR-13: an unknown effect always names what to reconcile by):
/// the route's idempotency record, by the 8-byte fingerprint of its `Idempotency-Key` as lowercase hex
/// (`ReconcileRef::Idempotency`; never the key itself, which CP-023 never holds), so a replay under the same key
/// reconciles.
pub(crate) fn unknown(id: &[u8; 16], key_fingerprint: &[u8; 8]) -> DispatchResponse {
    dispatch::problem_response_reconciled(
        nv_stx_errors::err::ERR_OUTCOME_UNKNOWN,
        id,
        Some(nv_stx_errors::map::problem::ProblemReconcile::idempotency(
            key_fingerprint,
        )),
    )
    .unwrap_or_else(|| refuse(nv_stx_errors::err::ERR_OUTCOME_UNKNOWN, id))
}

/// Whether CP-019's problem leaves the write's outcome unknown: SEAM-20 effect `unknown`, which `MD_AMBIGUOUS_COMMIT`
/// has. Such a problem carries CP-019's own `reconcile` (a `commit` identity, operator audience only), so it is never
/// shown to this route's caller as it is.
pub(crate) fn outcome_unknown(r: &DispatchResponse) -> bool {
    serde_json::from_slice::<serde_json::Value>(&r.body)
        .is_ok_and(|p| p.get("effect").and_then(serde_json::Value::as_str) == Some("unknown"))
}

/// The kinds the answer echoes: each default's, when the request named it.
#[derive(Clone, Copy, Default)]
struct Echo {
    compression: Option<&'static str>,
    dedup: Option<&'static str>,
}

/// The public answer to CP-019's (SEAM-17 §3.4, nv-stx's ruling of 13 November 2026): a 200 becomes
/// `{"namespace_id", "encryption_default", "revision"}` with the revision as a JSON decimal string and the ETag. A
/// refusal whose outcome is unknown (`MD_AMBIGUOUS_COMMIT`) becomes `ERR_OUTCOME_UNKNOWN` reconciled by the key
/// fingerprint, as an unanswered forward does (#2250 review M1); any other status (a stale `If-Match`, a concealed
/// namespace) is CP-019's problem document, passed through. A 200 with no revision cannot be answered as a success:
/// `ERR_OUTCOME_UNKNOWN` (it committed, at a version CP-023 cannot name).
fn answer(
    r: DispatchResponse,
    target: &ProfileTarget,
    id: &[u8; 16],
    key_fingerprint: &[u8; 8],
    encryption_kind: &str,
    echo: Echo,
) -> DispatchResponse {
    if r.status != 200 {
        // SEAM-20 INV-ERR-13: an unknown effect names what the caller reconciles by: its own idempotency record (the
        // key fingerprint), never CP-019's operator-only commit identity
        if outcome_unknown(&r) {
            tracing::warn!(
                "cp-023: CP-019's commit outcome is unknown; answered as outcome unknown"
            );
            return unknown(id, key_fingerprint);
        }
        return r;
    }
    let (Some(revision), Ok(ns)) = (
        r.etag_revision,
        nv_stx_types::id::NamespaceId::from_bytes(target.namespace),
    ) else {
        tracing::error!("cp-023: CP-019 answered 200 with no revision");
        return unknown(id, key_fingerprint);
    };
    // SEAM-17 INV-MGT-12: the write's T1 audit row, in this namespace, committed with it; anything else is not a success
    if let Err(why) = dispatch::check_route_audit(&r, &target.tenant, &target.namespace) {
        tracing::error!(
            ?why,
            "cp-023: CP-019 answered 200 without this namespace's T1 audit reference"
        );
        return unknown(id, key_fingerprint);
    }
    let mut body = serde_json::json!({
        "namespace_id": ns.to_string(),
        // (S4.10b) the kind of the encryption default this version was written with
        "encryption_default": {"kind": encryption_kind},
        "revision": revision.to_string(),
    });
    // (S4.8 task 3, S4.9 slice 1) the compression and dedup defaults this version was written with, when named
    if let Some(o) = body.as_object_mut() {
        for (name, kind) in [
            ("compression_default", echo.compression),
            ("dedup_default", echo.dedup),
        ] {
            if let Some(kind) = kind {
                o.insert(name.into(), serde_json::json!({ "kind": kind }));
            }
        }
    }
    DispatchResponse {
        status: 200,
        body: body.to_string().into_bytes(),
        etag_revision: Some(revision),
        audit_ref: r.audit_ref,
    }
}

/// The caller and the key fingerprint the agent filled in (fields 3, 4, 9 and 14): cluster authority, a principal of
/// that cluster, the route's required idempotency binding, and the principal state generation the session was verified
/// at. `None` when any is missing or malformed: a host defect, since the agent fills them for every dispatch of this
/// cluster route.
pub(crate) fn caller_of(request: &DispatchRequest) -> Option<(PrincipalContext, [u8; 8])> {
    let authority = request.authority.as_ref()?.to_domain()?;
    let principal = request.principal.as_ref()?.to_domain()?;
    let fp = request.idempotency.as_ref()?.fingerprint()?;
    (matches!(authority, AuthorityScope::Cluster(_))
        && principal.authority == authority
        && request.principal_state_generation != 0)
        .then_some((principal, fp))
}

/// CP-023's production [`ProfileAuthorizer`] until role bindings exist (KMS 2e (ii-a2), nv-stx5's ruling C): a cheap
/// pre-check only, that the caller is a principal of the target's own tenant. The decision itself is CP-019's owner
/// check, in the write's own transaction (the tenant's Active root, Active at the session's generation; SEAM-14
/// INV-AUZ-62, OD-AUZ-30), which this never replaces. A refusal here is the same `AUZ_DENIED` CP-019 answers, so the
/// two are indistinguishable to the caller.
#[derive(Clone, Copy, Debug, Default)]
pub struct TenantHomePrecheck;

impl ProfileAuthorizer for TenantHomePrecheck {
    fn may_update(
        &self,
        principal: &PrincipalContext,
        target: &ProfileTarget,
    ) -> Result<(), ErrorCode> {
        // SEAM-14 INV-AUZ-62: a system principal or another tenant's can never be this tenant's root
        match principal.home {
            nv_stx_types::principal::PrincipalHome::Tenant(t) if *t.as_bytes() == target.tenant => {
                Ok(())
            }
            _ => Err(nv_stx_errors::auz::AUZ_DENIED),
        }
    }
}

/// Handles one `PATCH /v1/namespaces/{namespace_id}/security-profile` (module docs). `request` is the route's
/// dispatch as the agent sent it (its fields already checked by `decode_request`). The principal judged is its field
/// 4; the reconcile reference of an unknown outcome is field 9's key fingerprint (the agent computes it; CP-023 never
/// sees the key).
pub fn update(
    request: &DispatchRequest,
    authz: &dyn ProfileAuthorizer,
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let (Some(target), Some((principal, fp))) =
        (target_of(&request.target_chain), caller_of(request))
    else {
        return refuse(nv_stx_errors::err::ERR_MALFORMED_MESSAGE, &id);
    };
    let key_fingerprint = &fp;
    // SEAM-14 INV-AUZ-34: the key-admin decision comes first, before the request's other fields are judged
    if let Err(code) = authz.may_update(&principal, &target) {
        tracing::info!(code = %code, "cp-023: security-profile update refused by authorization");
        return refuse(code, &id);
    }
    let Some(if_match) = request.if_match else {
        return refuse(nv_stx_errors::err::ERR_PRECONDITION_REQUIRED, &id);
    };
    let Asked {
        encryption,
        compression,
        dedup,
    } = match default_of(&request.body) {
        Ok(d) => d,
        Err(code) => return refuse(code, &id),
    };
    // the kinds the answer echoes: the encryption default's always, the compression and dedup defaults' when the body
    // named them
    let kind_of = |none: bool| if none { "none" } else { "selected" };
    let encryption_kind = kind_of(encryption.kind != ENCRYPTION_KIND_SELECTED);
    let echo = Echo {
        compression: compression
            .as_ref()
            .map(|c| kind_of(c.kind == COMPRESSION_KIND_NONE)),
        dedup: dedup.as_ref().map(|d| kind_of(d.kind == DEDUP_KIND_NONE)),
    };
    let default = DefaultsUpdate {
        encryption,
        compression,
        dedup,
    };
    // The SEAM-16 §3.19.5 inner hop (KMS 2e (ii-a2)): fields 4, 9 and 14 are copied from the open dispatch as-is; the
    // agent compares them byte for byte with its own record of that dispatch and closes the session on any
    // difference, so the provider can attribute the write only to the caller the agent verified. Field 3 stays unset
    // (the provider adds no authority).
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER_OPERATION.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        if_match: Some(if_match),
        idempotency: request.idempotency.clone(),
        // S4.8 task 3: an update naming no compression keeps the encryption default's own encoding, byte for byte
        body: default.encode(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => answer(r, &target, &id, key_fingerprint, encryption_kind, echo),
        Forwarded::NotSent => {
            tracing::warn!("cp-023: security-profile update not forwarded; nothing committed");
            refuse(nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!(
                "cp-023: security-profile update forwarded with no answer; outcome unknown"
            );
            unknown(&id, key_fingerprint)
        }
    }
}

#[cfg(test)]
mod tests;
