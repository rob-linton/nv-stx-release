//! S4.18 T5-2: storage's answers to CP-005's two import inner operations (host method 0x0101), each relayed by the agent
//! only inside its own route (`nv_stx_mgmt_api::dispatch::BOUND_INNER_OPERATIONS`). SEAM-24 §3.16 `ImportAdmission`
//! (CT-BAK-30), with nv-stx5's SEAM-24 rulings, nv-stx's kernel conditions and nv-stx7's SEAM-14 conditions 1-8 (as
//! amended: a refused row for root-check refusals only).
//!
//! **`metadata.import.admit`** (`POST /v1/namespaces/{namespace_id}/imports`, audit code 152), in this order, each
//! refusal before anything after it is read or written:
//! 1. **Request.** `target_chain` is exactly `[tenant, namespace]`, fields 4, 9 and 14 are present; the body is
//!    `{source{dest_id, export_id}, source_anchor_spki, bucket_mapping}` with unknown members refused, `dest_id` 32
//!    lowercase hex digits, `export_id` a canonical typed `ExportId` (so no `/`, `..` or empty segment can reach a key),
//!    the anchor standard base64 of 1..=[`MAX_ANCHOR_DER`] DER bytes and 1..=64 mapping entries of valid bucket names.
//!    Else `ERR_MALFORMED_MESSAGE`.
//! 2. **Audit boot epoch, admission, deadline** (`ERR_DEPENDENCY_UNAVAILABLE`, `ERR_DEADLINE_EXCEEDED`).
//! 3. **Package read** (a `backup-loopback` build only, F1, which `dev-gate` implies: the kernel feature
//!    `backup-read-mint` is enabled by storage's `backup-loopback` alone, so elsewhere the route is
//!    `ERR_FEATURE_PLANNED` and nothing is read). For the header (`export`, kind 10)
//!    and then the manifest (`manifest`, kind 12), and nothing else: CP-019's `read_import_source` in one snapshot (this
//!    namespace's cp-005 E-11 development-loopback Destination `dest_id`, the #2308 owner check, the Active bucket, the
//!    owner's `s3:GetObject` decision over the R4 guards), the kernel's `accept_owner_read_decision`, then
//!    `mint_import_read_context` (the key strictly under `<prefix>/nvstx-exp/v1/<export_id>/`, the prefix from the
//!    live Destination record only), then `GetEngine::get` with the size cap checked from the head before any body byte
//!    ([`MAX_HEADER_BYTES`], [`MAX_MANIFEST_BYTES`]).
//!    - Before the mint (another namespace's or a non-loopback Destination, a non-owner, an inactive namespace): the
//!      concealed `ERR_CONCEALED_NOT_FOUND`, no record, no audit row (nv-stx5), a `tracing::info` line only.
//!    - In the mint, a stale generation or admission: retryable (`AUZ_POLICY_CHANGED`, `ERR_DEPENDENCY_UNAVAILABLE`), no
//!      record, a `tracing::warn` naming the import; a retry with the same key runs the admission again.
//!    - In the mint, the root check: the import is refused at I2 (`BAK_REPOSITORY_INTEGRITY`) with its record and row.
//! 4. **Verify** (`nv_stx_backup::export::verify_package`): the signed manifest under the operator's anchor, then the
//!    header against the digest the manifest commits to, before any header field is read. A package that does not
//!    verify, or names another export than the one asked, is unverified: I2. Header data is data, never authority (nv-stx7
//!    condition 5): nothing it names becomes scope, a key or a mint input; only the verified source tenant, namespace and
//!    trust class reach I1 and I3.
//! 5. **IDs.** The `im` from the kernel (`IssuedBy<Storage>`), the CommitId and the audit and outbox event IDs.
//! 6. **Admit.** CP-019's `admit_import` under an `ImportAdmit` scope of the kernel's grant on a live view: the fence
//!    Active, the Destination re-read, the mapped buckets, `ImportAdmission` I1-I5, then the ImportRecord, the
//!    `bak.import.admitted` or `bak.import.refused` T1 row and the 0x0B record in one commit.
//! 7. **Answer.** Admitted: `202` with the [`view`] and the T1 row's AuditRef. Refused: the refusal code's problem
//!    document with the AuditRef (the import exists, state `refused`). A replay answers the first outcome.
//!    `MD_AMBIGUOUS_COMMIT` carries the CommitId.
//!
//! **`metadata.import.get`** (`GET /v1/namespaces/{namespace_id}/imports/{import_id}`, no audit): the request (fields 4
//! and 14, body `{"import_id"}`), admission and deadline, then CP-019's `read_import_record` (the owner check first, the
//! row under this namespace's key; every refusal the one concealed `ERR_CONCEALED_NOT_FOUND`), answered `200` [`view`].

use nv_stx_backup::import::{BucketMapping, ImportCheck, ImportSource};
use nv_stx_cp_019_tikv_metadata::import_admit::{AdmitFacts, ImportAdmitRequest, ImportAdmitted};
use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::ImportAsk;
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_errors::{Deadline, ErrorCode, err, md};
use nv_stx_metadata::authority::{MdError, OutboxEventDraft};
use nv_stx_metadata::records::backup_import::{ImportRecord, STATE_ADMITTED, STATE_REFUSED};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{CommitId, ExportId, ImportId, OutboxEventId, RequestId};
use nv_stx_types::name::BucketName;
use nv_stx_types::principal::{AuthorityScope, PrincipalContext};
use nv_stx_types::profile::TrustClass;

use super::{Caller, caller_of, chain_scope, deadline_of};

/// The forwarding provider admitted to name both operations.
pub(crate) const CP_005: &str = super::backup_policy::CP_005;
/// The route's registry operation (SEAM-17 API-C11), recorded in the idempotency record and the audit details.
const OPERATION: &str = dispatch::OPERATION_IMPORTS_CREATE;
/// The route's registry `audit_code` (SEAM-17; xtask audit_codes CODES): the event's `action`.
pub(crate) const ACTION_IMPORTS_CREATE: u32 = 152;
/// The most header container bytes read (from the head, before any body byte).
#[cfg_attr(not(feature = "backup-loopback"), allow(dead_code))] // the package read is a backup-loopback build's only
pub(crate) const MAX_HEADER_BYTES: usize = 64 * 1024;
/// The most manifest container bytes read (from the head, before any body byte).
#[cfg_attr(not(feature = "backup-loopback"), allow(dead_code))] // the package read is a backup-loopback build's only
pub(crate) const MAX_MANIFEST_BYTES: usize = dispatch::REPOSITORY_GET_MAX_REPLY_BYTES;
/// The longest operator anchor (DER SubjectPublicKeyInfo) accepted; the route caps its base64 text at 2048 characters.
pub(crate) const MAX_ANCHOR_DER: usize = 1536;
/// The most bucket mapping entries (the route's `bucket_mapping.maxItems`).
const MAX_MAPPING: usize = 64;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceBody {
    dest_id: String,
    export_id: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingBody {
    source: String,
    destination: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmitBody {
    source: SourceBody,
    source_anchor_spki: String,
    bucket_mapping: Vec<MappingBody>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GetBody {
    import_id: String,
}

/// An admission's request, checked before anything is minted, read or written (module docs step 1).
pub(crate) struct AdmitInput {
    pub(crate) scope: NamespaceScope,
    caller: Caller,
    #[cfg_attr(not(feature = "backup-loopback"), allow(dead_code))]
    // the package read is a backup-loopback build's only
    pub(crate) principal: PrincipalContext,
    #[cfg_attr(not(feature = "backup-loopback"), allow(dead_code))]
    // the package read is a backup-loopback build's only
    pub(crate) request_id: RequestId,
    pub(crate) dest_id: [u8; 16],
    pub(crate) export: ExportId,
    pub(crate) anchor_der: Vec<u8>,
    pub(crate) mapping: Vec<BucketMapping>,
}

fn hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Standard base64 with padding, no whitespace (the route's pattern).
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| {
        B64.iter()
            .position(|&x| x == c)
            .and_then(|p| u32::try_from(p).ok())
    };
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    let chunks = b.chunks(4).count();
    for (n, c) in b.chunks(4).enumerate() {
        let last = n + 1 == chunks;
        let pad = c.iter().rev().take_while(|&&x| x == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut acc = 0u32;
        for (i, &x) in c.iter().enumerate() {
            let v = if i >= 4 - pad { 0 } else { val(x)? };
            acc = (acc << 6) | v;
        }
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(bytes.get(1..4 - pad)?);
    }
    Some(out)
}

/// `request`'s [`AdmitInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`.
fn admit_input(request: &DispatchRequest) -> Result<AdmitInput, ErrorCode> {
    let bad = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(bad)?;
    let caller = caller_of(request).ok_or(bad)?;
    let principal = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .ok_or(bad)?;
    let id = <[u8; 16]>::try_from(request.request_id.as_slice()).map_err(|_| bad)?;
    let request_id = RequestId::from_bytes(id).map_err(|_| bad)?;
    let body: AdmitBody = serde_json::from_slice(&request.body).map_err(|_| bad)?;
    let dest_id = hex16(&body.source.dest_id).ok_or(bad)?;
    // nv-stx5 (a): the one caller-named part of the package root, a canonical typed ID before any use
    let export = ExportId::parse_text(&body.source.export_id).map_err(|_| bad)?;
    if export.to_text() != body.source.export_id {
        return Err(bad);
    }
    let anchor_der = b64_decode(&body.source_anchor_spki)
        .filter(|d| !d.is_empty() && d.len() <= MAX_ANCHOR_DER)
        .ok_or(bad)?;
    if !(1..=MAX_MAPPING).contains(&body.bucket_mapping.len()) {
        return Err(bad);
    }
    let mapping = body
        .bucket_mapping
        .iter()
        .map(|m| {
            Ok(BucketMapping {
                source: BucketName::new(&m.source).map_err(|_| bad)?,
                destination: BucketName::new(&m.destination).map_err(|_| bad)?,
            })
        })
        .collect::<Result<Vec<_>, ErrorCode>>()?;
    Ok(AdmitInput {
        scope,
        caller,
        principal,
        request_id,
        dest_id,
        export,
        anchor_der,
        mapping,
    })
}

/// The IDs one admission draws from the storage kernel (module docs step 5).
struct AdmitIds {
    commit: CommitId,
    import: ImportId,
    audit_event: [u8; 16],
    outbox: OutboxEventId,
}

fn draw_ids(
    entropy: &mut impl nv_stx_types::id::IdEntropy,
) -> Result<AdmitIds, nv_stx_types::DomainError> {
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_types::id::{AuditEventKind, CommitKind, ImportKind, OutboxEventKind};
    Ok(AdmitIds {
        commit: ids::mint::<Storage, CommitKind>(entropy)?,
        // The destination kernel issues the import's ID (SEAM-24 §3.16); CP-005 never selects it
        import: ids::mint::<Storage, ImportKind>(entropy)?,
        audit_event: *ids::mint::<Storage, AuditEventKind>(entropy)?.as_bytes(),
        outbox: ids::mint::<Storage, OutboxEventKind>(entropy)?,
    })
}

/// Everything the admission's `bak.import.admitted` / `bak.import.refused` row carries but what only the transaction
/// knows (SEAM-18 §3.6).
pub(crate) struct AdmitEvent {
    scope: NamespaceScope,
    node: [u8; 16],
    boot_epoch: u32,
    actor: [u8; 16],
    request_id: [u8; 16],
    occurred_unix_ns: i64,
    commit: CommitId,
    export: ExportId,
    objects_total: u64,
    key_fingerprint: [u8; 8],
    idempotency_digest: Option<[u8; 32]>,
    audit_event: [u8; 16],
    outbox: OutboxEventId,
}

/// The record's `check` number of a refusal.
fn check_no(c: ImportCheck) -> u32 {
    match c {
        ImportCheck::I1 => 1,
        ImportCheck::I2 => 2,
        ImportCheck::I3 => 3,
        ImportCheck::I4 => 4,
        ImportCheck::I5 => 5,
    }
}

impl AdmitEvent {
    /// The T1 `audit.required` draft (partition 0) of the admission `f`, in a namespace at policy generation
    /// `policy_generation`, and its event ID (CP-019's `AdmitAudit`).
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the codec refuses the event: nothing commits.
    pub(crate) fn draft(
        &self,
        f: &AdmitFacts,
        policy_generation: u64,
    ) -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        let common = Some(proto::MgtCommon {
            origin: proto::MgtOrigin::HttpCluster as i32,
            operation_name: OPERATION.into(),
            route_registry_version: u32::from(nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION),
            accepted_async: false,
        });
        let (kind_code, details) = match f.refusal {
            None => (
                nv_stx_telemetry::audit::kinds::BAK_IMPORT_ADMITTED,
                Details::BakImportAdmitted(proto::BakImportAdmitted {
                    common,
                    import_id: f.import.as_bytes().to_vec(),
                    export_id: self.export.as_bytes().to_vec(),
                    objects_total: self.objects_total,
                    key_fingerprint: self.key_fingerprint.to_vec(),
                }),
            ),
            Some(r) => (
                nv_stx_telemetry::audit::kinds::BAK_IMPORT_REFUSED,
                Details::BakImportRefused(proto::BakImportRefused {
                    common,
                    import_id: f.import.as_bytes().to_vec(),
                    export_id: self.export.as_bytes().to_vec(),
                    check: check_no(r.check),
                    code: r.code.name().into(),
                    key_fingerprint: self.key_fingerprint.to_vec(),
                }),
            ),
        };
        let event = proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.audit_event.to_vec(),
            kind_code,
            stream: Some(super::profile_stream(self.scope)),
            occurred_unix_ns: self.occurred_unix_ns,
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: self.node.to_vec(),
                    service: "storage".into(),
                    boot_epoch: u64::from(self.boot_epoch),
                    console_id: Vec::new(),
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::Principal(proto::PrincipalActor {
                    principal_id: self.actor.to_vec(),
                    ..Default::default()
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(super::namespace_scope(self.scope)),
                resource_kind: "namespace_import".into(),
                resource_id: f.import.as_bytes().to_vec(),
            }),
            action: ACTION_IMPORTS_CREATE,
            // a refused import's row says it failed, with the refusal's registered code (XO ruling on #3639, 22 Nov; as
            // main's bak.restore.failed rows), never Succeeded
            outcome: Some(proto::AuditOutcome {
                outcome: Some(match f.refusal {
                    None => Outcome::Succeeded(proto::Succeeded {}),
                    Some(r) => Outcome::Failed(proto::Failed {
                        error_code: r.code.name().into(),
                    }),
                }),
            }),
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(proto::AuditDetails {
                details: Some(details),
            }),
            ..Default::default()
        };
        let data = nv_stx_telemetry::audit::encode(&event).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC import admit: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            OutboxEventDraft {
                event_id: self.outbox,
                class: nv_stx_metadata::outbox::EventClass::AuditRequired,
                partition: super::PROFILE_PARTITION,
                time_ns: self.occurred_unix_ns,
                commit_id: Some(self.commit),
                policy_generation,
                trace_id: None,
                data,
            },
            self.audit_event,
        ))
    }
}

/// The package's two containers as read (module docs step 3), or why not.
#[cfg_attr(not(feature = "backup-loopback"), allow(dead_code))] // the package read is a backup-loopback build's only
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PackageRead {
    /// The header (kind 10) and manifest (kind 12) container bytes, and the importing namespace's live trust class
    /// (its profile, read with the namespace the mint ran under) for I3.
    Read {
        header: Vec<u8>,
        manifest: Vec<u8>,
        destination: TrustClass,
    },
    /// Refused before the mint: the concealed not-found, no record.
    Concealed,
    /// The mint's root check refused the key: the import is refused at I2 with its record (the live trust class
    /// rides along so the record never names a defaulted one).
    RootRefused { destination: TrustClass },
    /// A refusal that writes no record (stale generation or admission, a store failure, no data path, a size cap):
    /// answered with this code.
    Refused(ErrorCode),
}

/// CP-019, the kernel and the data path behind the two operations (the product's is [`super::ProductHandler`]; tests
/// script one).
pub(crate) trait ImportOps {
    /// Whether this instance's admission verifies now.
    fn admitted(&self) -> bool;
    /// The audit boot epoch (>= 1), `None` when the S1 spool did not open.
    fn boot_epoch(&self) -> Option<u32>;
    /// This node (the audit source).
    fn node(&self) -> [u8; 16];
    /// The package's header and manifest for `input` before `deadline` (module docs step 3).
    fn read_package(&self, input: &AdmitInput, deadline: Deadline) -> PackageRead;
    /// CP-019's `admit_import` of `req` in `scope` under an `ImportAdmit` scope of the kernel's grant, self-marked with
    /// `commit`, before `deadline` (module docs step 6); `audit` is given the admission's facts and the namespace's
    /// policy generation.
    ///
    /// # Errors
    /// The grant's or CP-019's error (nothing written).
    fn admit(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        deadline: Deadline,
        req: ImportAdmitRequest<'_>,
        audit: &AdmitEvent,
    ) -> Result<ImportAdmitted, MdError>;
    /// The owner's import `ask.import` of `ask.scope`, `None` concealed.
    ///
    /// # Errors
    /// The registered code to answer.
    fn import(&self, ask: &ImportAsk) -> Result<Option<ImportRecord>, ErrorCode>;
}

/// What verification gives the admission (module docs step 4).
struct Verified {
    source: ImportSource,
    verified: bool,
    package_buckets: Vec<BucketName>,
    objects_total: u64,
    manifest_digest: [u8; 32],
}

/// Verifies the package read for `input` (module docs step 4); an unverified package names no source.
fn verify(input: &AdmitInput, header: &[u8], manifest: &[u8]) -> Verified {
    let unverified = |why: &str| {
        tracing::info!(
            why,
            "SCC import admit: the package does not verify; refused at I2"
        );
        Verified {
            // read only when verified (ImportFacts): the destination stands in, never a header field
            source: ImportSource {
                export_id: input.export,
                tenant: input.scope.tenant,
                namespace: input.scope.namespace,
                trust_class: TrustClass::TrustedInfrastructure,
            },
            verified: false,
            package_buckets: Vec::new(),
            objects_total: 0,
            manifest_digest: [0; 32],
        }
    };
    let p = match nv_stx_backup::export::verify_package(manifest, header, &input.anchor_der) {
        Ok(p) => p,
        Err(e) => return unverified(e.code().name().unwrap_or("unregistered")),
    };
    // nv-stx7 condition 5: the verified header is data; it must name the export asked, nothing it names becomes scope
    if p.header.export_id != input.export || p.manifest.export_id != input.export {
        return unverified("the package names another export");
    }
    let trust_class = match p.header.trust_class {
        nv_stx_backup::export::TRUST_CLASS_TRUSTED_INFRASTRUCTURE => {
            TrustClass::TrustedInfrastructure
        }
        nv_stx_backup::export::TRUST_CLASS_CONFIDENTIAL_NAMESPACE => {
            TrustClass::ConfidentialNamespace
        }
        _ => return unverified("an unknown trust class"),
    };
    let Ok(package_buckets) = p
        .manifest
        .buckets
        .iter()
        .map(|b| BucketName::new(b))
        .collect::<Result<Vec<_>, _>>()
    else {
        return unverified("a bucket name the package lists is not valid");
    };
    Verified {
        source: ImportSource {
            export_id: input.export,
            tenant: p.header.tenant,
            namespace: p.header.namespace,
            trust_class,
        },
        verified: true,
        package_buckets,
        objects_total: p.manifest.count,
        manifest_digest: p.manifest.digest,
    }
}

/// A response with no problem document (the renderer refused even `ERR_INTERNAL`).
fn bare(status: u32) -> DispatchResponse {
    DispatchResponse {
        status,
        body: Vec::new(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

/// The problem document of `code` for request `id`.
fn refusal(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    tracing::info!(code = %code, "SCC import operation refused");
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or_else(|| bare(500))
}

/// The encoded AuditRef of the admission's T1 row.
fn admit_audit_ref(scope: NamespaceScope, a: &ImportAdmitted) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    use prost::Message as _;
    AuditRef {
        stream: Some(super::profile_stream(scope)),
        event_id: a.audit_event_id.to_vec(),
        position: Some(Position::Outbox(OutboxPosition {
            partition: u32::from(a.audit.partition),
            commit_order: a.audit.commit_order,
        })),
    }
    .encode_to_vec()
}

/// The registered code of a refused record's `code` name.
fn refused_code(name: &str) -> ErrorCode {
    nv_stx_errors::registry::lookup_name(name).map_or(err::ERR_INTERNAL, |e| e.code())
}

/// The whole admission for `request` (module docs), with the kernel clock `clock` and the entropy `entropy`.
pub(crate) fn admit<O: ImportOps>(
    ops: &O,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: std::io::Result<nv_stx_kernel_clock::KernelClockReading>,
    entropy: &mut impl nv_stx_types::id::IdEntropy,
    occurred_unix_ns: i64,
) -> DispatchResponse {
    let input = match admit_input(request) {
        Ok(i) => i,
        Err(code) => return refusal(code, id),
    };
    let Some(boot_epoch) = super::boot_epoch_of(ops.boot_epoch()) else {
        return refusal(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    };
    // SEAM-13 INV-ID-09: an instance whose admission does not verify now reads and admits nothing
    if !ops.admitted() {
        return refusal(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    }
    let deadline = match deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return refusal(code, id),
    };
    // SEAM-24 INV-BAK-10: (I3) the destination's trust class is the live namespace's, read with the package, never a
    // default (nv-stx7 SEAM-14/24 ruling on #3639, 22 Nov: fail closed)
    let (v, destination) = match ops.read_package(&input, deadline) {
        PackageRead::Read {
            header,
            manifest,
            destination,
        } => (verify(&input, &header, &manifest), destination),
        // SEAM-20 INV-ERR-06: a foreign or missing Destination, a non-owner and an inactive namespace are one answer
        PackageRead::Concealed => return refusal(err::ERR_CONCEALED_NOT_FOUND, id),
        PackageRead::Refused(code) => return refusal(code, id),
        // nv-stx7 condition 8 as amended: a key the mint's root check refused is an integrity refusal with its row
        PackageRead::RootRefused { destination } => {
            tracing::error!(
                "SCC import admit: the import mint refused a package key; refused at I2"
            );
            (
                Verified {
                    // read only when verified (ImportFacts): the destination stands in, never a header field
                    source: ImportSource {
                        export_id: input.export,
                        tenant: input.scope.tenant,
                        namespace: input.scope.namespace,
                        trust_class: destination,
                    },
                    verified: false,
                    package_buckets: Vec::new(),
                    objects_total: 0,
                    manifest_digest: [0; 32],
                },
                destination,
            )
        }
    };
    let Ok(ids) = draw_ids(entropy) else {
        tracing::error!("SCC import admit: the kernel drew no IDs");
        return refusal(err::ERR_INTERNAL, id);
    };
    let event = AdmitEvent {
        scope: input.scope,
        node: ops.node(),
        boot_epoch,
        actor: *input.caller.principal.as_bytes(),
        request_id: *id,
        occurred_unix_ns,
        commit: ids.commit,
        export: input.export,
        objects_total: v.objects_total,
        key_fingerprint: input.caller.fingerprint,
        idempotency_digest: input.caller.actor_key_digest,
        audit_event: ids.audit_event,
        outbox: ids.outbox,
    };
    let idem = ProfileIdempotency {
        actor: input.caller.principal,
        key_fingerprint: input.caller.fingerprint,
        binding_digest: input.caller.digest,
        operation: OPERATION.into(),
        committed_unix_ms: occurred_unix_ns.div_euclid(1_000_000).max(1),
        principal_state_generation: input.caller.principal_state_generation,
    };
    let req = ImportAdmitRequest {
        import: ids.import,
        dest_id: input.dest_id,
        destination_trust_class: destination,
        source: v.source,
        manifest_verified: v.verified,
        package_buckets: &v.package_buckets,
        mapping: &input.mapping,
        objects_total: v.objects_total,
        manifest_digest: v.manifest_digest,
        anchor_spki_sha256: nv_stx_backup::export::sha256(&input.anchor_der),
        idem: &idem,
    };
    match ops.admit(input.scope, ids.commit, deadline, req, &event) {
        Ok(a) => {
            tracing::info!(
                import = %a.import.to_text(),
                state = a.record.state,
                check = a.record.check,
                replayed = a.replayed,
                "SCC import admit: the admission committed with its T1 row and idempotency record"
            );
            let audit_ref = admit_audit_ref(input.scope, &a);
            if a.record.state == STATE_ADMITTED {
                match view(&a.record) {
                    Ok(v) => DispatchResponse {
                        status: 202,
                        body: v.to_string().into_bytes(),
                        etag_revision: None,
                        audit_ref,
                    },
                    Err(code) => refusal(code, id),
                }
            } else {
                // the import exists, state refused: its code's problem document, with the row that recorded it
                let mut r = refusal(refused_code(&a.record.code), id);
                r.audit_ref = audit_ref;
                r
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: ids.commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .unwrap_or_else(|| refusal(err::ERR_INTERNAL, id))
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC import admit refused");
            refusal(e.code(), id)
        }
    }
}

/// `request`'s [`ImportAsk`]; `Ok(None)` for a principal outside cluster authority (concealed).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`.
fn get_input(request: &DispatchRequest) -> Result<Option<ImportAsk>, ErrorCode> {
    let bad = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(bad)?;
    let principal = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .ok_or(bad)?;
    // SEAM-14 INV-AUZ-62: without the session's generation the owner check cannot run
    if request.principal_state_generation == 0 {
        return Err(bad);
    }
    let body: GetBody = serde_json::from_slice(&request.body).map_err(|_| bad)?;
    let import = ImportId::parse_text(&body.import_id).map_err(|_| bad)?;
    // SEAM-14 INV-AUZ-13: a node-authority principal is no tenant's root; the same answer as a non-owner
    if !matches!(principal.authority, AuthorityScope::Cluster(_)) {
        return Ok(None);
    }
    Ok(Some(ImportAsk {
        scope,
        principal: principal.principal,
        principal_state_generation: request.principal_state_generation,
        import,
    }))
}

/// The public `ImportView` of a held ImportRecord row (SEAM-17 components `ImportView`).
///
/// # Errors
/// `ERR_INTERNAL` for a row breaking its record rules.
pub(crate) fn view(r: &ImportRecord) -> Result<serde_json::Value, ErrorCode> {
    let im = <[u8; 16]>::try_from(r.import_id.as_slice())
        .ok()
        .and_then(|b| ImportId::from_bytes(b).ok())
        .ok_or(err::ERR_INTERNAL)?;
    let xp = <[u8; 16]>::try_from(r.export_id.as_slice())
        .ok()
        .and_then(|b| ExportId::from_bytes(b).ok())
        .ok_or(err::ERR_INTERNAL)?;
    let mut v = serde_json::json!({
        "import_id": im.to_text(),
        "export_id": xp.to_text(),
        "objects_published": r.objects_published.to_string(),
        "objects_total": r.objects_total.to_string(),
    });
    match r.state {
        STATE_ADMITTED => v["state"] = "admitted".into(),
        STATE_REFUSED => {
            v["state"] = "refused".into();
            v["code"] = r.code.clone().into();
        }
        _ => return Err(err::ERR_INTERNAL),
    }
    Ok(v)
}

/// The whole get for `request` (module docs), with the kernel clock `clock`.
pub(crate) fn get<O: ImportOps>(
    ops: &O,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: std::io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse {
    let answer = (|| {
        let ask = get_input(request)?;
        // SEAM-13 INV-ID-09: an instance whose admission does not verify now answers nothing
        if !ops.admitted() {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        }
        deadline_of(request.deadline_unix_ms, clock)?;
        let Some(ask) = ask else {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        };
        // SEAM-20 INV-ERR-06: missing, another namespace's and not the owner's are one answer
        let r = ops.import(&ask)?.ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        view(&r).inspect_err(|_| {
            tracing::error!("SCC import get: an ImportRecord row breaks its record rules");
        })
    })();
    match answer {
        Ok(v) => DispatchResponse {
            status: 200,
            body: v.to_string().into_bytes(),
            etag_revision: None,
            audit_ref: Vec::new(),
        },
        Err(code) => refusal(code, id),
    }
}

/// The package read (module docs step 3): a `backup-loopback` build only (`dev-gate` implies it).
#[cfg(feature = "backup-loopback")]
mod package {
    use nv_stx_auth::action::ActionId;
    use nv_stx_auth::decision::AuthzTarget;
    use nv_stx_backup::destination::DestinationKind;
    use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::{
        BackupReadView, ImportSourceAsk, read_import_source,
    };
    use nv_stx_errors::{Deadline, auz, err};
    use nv_stx_kernel::authority::{
        AcceptRefusal, ExportReadTarget, LiveNamespace, accept_owner_read_decision,
        backup_export_root, mint_import_read_context,
    };
    use nv_stx_types::DomainError;
    use nv_stx_types::context::StorageFormatVersion;
    use nv_stx_types::id::ExportId;
    use nv_stx_types::name::{BucketName, ObjectKey};
    use nv_stx_types::profile::{NamespaceProfileRef, TrustClass};
    use std::str::FromStr as _;

    use super::super::repository_get::{Authorized, BackupLive, Deps, RepositoryRead, store_code};
    use super::{AdmitInput, PackageRead};

    /// The Destination's bucket and the package key `rel`, when its profile is a qualified development loopback, and
    /// the profile's prefix (nv-stx5 (a): the root only from `export_root_in`, the prefix only from this record).
    pub(super) fn loopback_export(
        dest: &nv_stx_metadata::records::destination::Destination,
        export: ExportId,
        rel: &str,
    ) -> Option<(BucketName, ObjectKey, String)> {
        let profile = nv_stx_backup::destination_codec::decode(&dest.backup_profile).ok()?;
        // nv-stx7 condition 7: a development loopback (E-11) only
        if profile.kind != DestinationKind::DevelopmentLoopback || profile.check(true).is_err() {
            return None;
        }
        let root = backup_export_root(&profile.prefix, export);
        // nv-stx7 condition 2: the kernel's root is SEAM-24's one function's, byte for byte
        if root != nv_stx_backup::export::export_root_in(&profile.prefix, export) {
            tracing::error!("SCC import admit: the kernel's export root differs from SEAM-24's");
            return None;
        }
        let full = ObjectKey::from_wire_bytes(format!("{root}{rel}").as_bytes()).ok()?;
        Some((profile.bucket, full, profile.prefix))
    }

    /// One package key's authorization: the snapshot, the acceptance, the mint; and the importing namespace's live
    /// trust class from that snapshot (I3).
    async fn authorize<S, G>(
        deps: &Deps<'_, S, G>,
        input: &AdmitInput,
        deadline: Deadline,
        rel: &str,
    ) -> Result<(Authorized, TrustClass), PackageRead>
    where
        S: nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore,
        G: nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns,
    {
        if !deps.development {
            return Err(PackageRead::Concealed);
        }
        let ask = ImportSourceAsk {
            scope: input.scope,
            principal: input.principal.principal,
            principal_state_generation: input.caller.principal_state_generation,
            dest_id: input.dest_id,
        };
        let prefix = std::cell::RefCell::new(None);
        let view = read_import_source(deps.store, deps.stand_ins, deps.providers, &ask, |d| {
            let (bucket, key, p) = loopback_export(d, input.export, rel)?;
            *prefix.borrow_mut() = Some(p);
            Some((bucket, key))
        })
        .await
        .map_err(|e| PackageRead::Refused(store_code(&e)))?;
        let (
            Some(BackupReadView {
                namespace,
                bucket,
                key,
                guards,
                decision,
            }),
            Some(prefix),
        ) = (view, prefix.into_inner())
        else {
            tracing::info!(
                "SCC import admit: the package source is not this owner's loopback; concealed"
            );
            return Err(PackageRead::Concealed);
        };
        let action = ActionId::from_str(nv_stx_kernel::authority::ACTION_GET_OBJECT)
            .map_err(|_| PackageRead::Refused(err::ERR_INTERNAL))?;
        let target = AuthzTarget::Object(bucket.bucket, key.clone());
        // SEAM-14 INV-AUZ-21: the kernel accepts the owner's decision before any context exists
        let accepted = accept_owner_read_decision(
            &input.principal,
            &input.scope,
            namespace.policy_generation,
            &guards,
            &target,
            &action,
            &decision,
        )
        .map_err(|r| {
            PackageRead::Refused(match r {
                AcceptRefusal::NotAllowed(_) => auz::AUZ_DENIED,
                AcceptRefusal::Malformed => err::ERR_INTERNAL,
                _ => auz::AUZ_POLICY_CHANGED,
            })
        })?;
        let bucket_id = bucket.bucket;
        let destination = namespace.trust_class;
        let live = BackupLive {
            local: *deps.local,
            admission: deps.admission,
            scope: input.scope,
            namespace: LiveNamespace {
                profile: NamespaceProfileRef {
                    profile_id: namespace.profile_id,
                    profile_version: namespace.profile_version,
                    trust_class: namespace.trust_class,
                },
                policy_generation: namespace.policy_generation,
                storage_format: StorageFormatVersion(namespace.storage_format_version.get()),
                namespace_epoch: namespace.namespace_epoch,
            },
            bucket,
        };
        let ctx = mint_import_read_context(
            &live,
            deps.local,
            ExportReadTarget {
                scope: input.scope,
                bucket: bucket_id,
                key: key.clone(),
                prefix: &prefix,
                export: input.export,
            },
            input.principal,
            &accepted,
            input.request_id,
            deadline,
        )
        .map_err(|e| match e {
            // nv-stx7 condition 8 as amended: a root-check refusal is an integrity refusal with its record
            DomainError::ScopeMismatch => PackageRead::RootRefused { destination },
            // retryable, no record: the same key runs the admission again
            DomainError::StaleGeneration => {
                tracing::warn!(
                    cause = "stale generation or admission",
                    "SCC import admit: the import mint refused; retryable"
                );
                PackageRead::Refused(auz::AUZ_POLICY_CHANGED)
            }
            other => {
                tracing::warn!(refusal = ?other, "SCC import admit: the import mint refused");
                PackageRead::Refused(err::ERR_INTERNAL)
            }
        })?;
        Ok((
            Authorized {
                ctx,
                bucket: bucket_id,
                key,
            },
            destination,
        ))
    }

    /// The header and then the manifest, each under its own snapshot, acceptance and mint, each capped from its head.
    pub(super) async fn read<S, G>(
        deps: &Deps<'_, S, G>,
        reader: &dyn RepositoryRead,
        input: &AdmitInput,
        deadline: Deadline,
    ) -> PackageRead
    where
        S: nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore,
        G: nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns,
    {
        let mut got: Vec<Vec<u8>> = Vec::with_capacity(2);
        let mut destination: Option<TrustClass> = None;
        for (rel, max) in [
            (nv_stx_backup::export::HEADER_PATH, super::MAX_HEADER_BYTES),
            (
                nv_stx_backup::export::MANIFEST_PATH,
                super::MAX_MANIFEST_BYTES,
            ),
        ] {
            let (a, class) = match authorize(deps, input, deadline, rel).await {
                Ok(a) => a,
                Err(r) => return r,
            };
            // the two snapshots must agree on the namespace's trust class; a profile change between them is a
            // retryable refusal, never one of the two picked
            match destination {
                Some(seen) if seen != class => {
                    tracing::warn!(
                        "SCC import admit: the namespace trust class changed between the package reads; retryable"
                    );
                    return PackageRead::Refused(auz::AUZ_POLICY_CHANGED);
                }
                _ => destination = Some(class),
            }
            match reader.read(a.ctx, a.bucket, a.key, max) {
                Ok(b) => got.push(b),
                Err(code) => return PackageRead::Refused(code),
            }
        }
        match (<[Vec<u8>; 2]>::try_from(got), destination) {
            (Ok([header, manifest]), Some(destination)) => PackageRead::Read {
                header,
                manifest,
                destination,
            },
            // SEAM-24 INV-BAK-10: no live trust class read is a refusal, never a defaulted one
            _ => PackageRead::Refused(err::ERR_INTERNAL),
        }
    }
}

// The product's operations: CP-019 over the shared TiKV authority, the kernel's grant on the live view
impl ImportOps for super::ProductHandler {
    fn admitted(&self) -> bool {
        self.own.admitted_now().is_ok()
    }
    fn boot_epoch(&self) -> Option<u32> {
        self.boot_epoch
    }
    fn node(&self) -> [u8; 16] {
        *self.local.issuer.node.as_bytes()
    }
    #[cfg(feature = "backup-loopback")]
    fn read_package(&self, input: &AdmitInput, deadline: Deadline) -> PackageRead {
        let Some(reader) = self.repository.as_ref() else {
            tracing::warn!("SCC import admit: no data path here; refused");
            return PackageRead::Refused(err::ERR_DEPENDENCY_UNAVAILABLE);
        };
        let deps = super::repository_get::Deps {
            store: &self.authority,
            stand_ins: &self.stand_ins,
            providers: self.authz.as_ref(),
            local: &self.local,
            // SEAM-13 INV-ID-09: expired, revoked or invalid: the kernel refuses the mint
            admission: self.own.admitted_now().ok(),
            // SEAM-19 INV-DEP-14: the current decision, read for this request; off refuses before the mint
            development: self.backup_development.on(),
        };
        self.rt
            .block_on(package::read(&deps, reader.as_ref(), input, deadline))
    }
    #[cfg(not(feature = "backup-loopback"))]
    fn read_package(&self, _input: &AdmitInput, _deadline: Deadline) -> PackageRead {
        // nv-stx's kernel condition 1: the package read mint is a development build's only; honestly unavailable here
        PackageRead::Refused(err::ERR_FEATURE_PLANNED)
    }
    fn admit(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        deadline: Deadline,
        req: ImportAdmitRequest<'_>,
        audit: &AdmitEvent,
    ) -> Result<ImportAdmitted, MdError> {
        let fail = |c: ErrorCode| nv_stx_errors::NvStxError::builder(c).build();
        let live = self.live(scope).map_err(fail)?;
        let policy_generation = live
            .namespace
            .as_ref()
            .map(|n| n.policy_generation.get())
            .ok_or_else(|| fail(err::ERR_CONCEALED_NOT_FOUND))?;
        // SEAM-03 INV-MD-02: the scope comes only from the kernel's grant on the live view, never the request
        let grant = match nv_stx_kernel::authority::mint_backup_policy_grant(
            &live,
            &self.local,
            scope,
            deadline,
        ) {
            Ok(g) => g,
            Err(nv_stx_types::DomainError::ScopeMismatch) => {
                return Err(fail(err::ERR_CONCEALED_NOT_FOUND));
            }
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC import admit: grant refused");
                return Err(fail(err::ERR_DEPENDENCY_UNAVAILABLE));
            }
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_import_admit(
            grant,
            commit,
            req.idem.actor,
        );
        self.rt.block_on(self.authority.authority().admit_import(
            &md_scope,
            req,
            |f: &AdmitFacts| audit.draft(f, policy_generation),
        ))
    }
    fn import(&self, ask: &ImportAsk) -> Result<Option<ImportRecord>, ErrorCode> {
        self.rt
            .block_on(
                nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::read_import_record(
                    &self.authority,
                    &self.stand_ins,
                    ask,
                ),
            )
            .map_err(|e| super::backups::store_code(&e))
    }
}

impl super::ProductHandler {
    /// (S4.18 T5-2) The admitted `metadata.import.admit` (module docs).
    pub(crate) fn import_admit(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        admit(
            self,
            id,
            request,
            nv_stx_kernel_clock::read(),
            &mut crate::exec::entropy::OsEntropy::new(),
            crate::exec::audit_s1::wall_ns(),
        )
    }

    /// (S4.18 T5-2) The admitted `metadata.import.get` (module docs).
    pub(crate) fn import_get(&self, id: &[u8; 16], request: &DispatchRequest) -> DispatchResponse {
        get(self, id, request, nv_stx_kernel_clock::read())
    }
}

#[cfg(test)]
mod tests;
