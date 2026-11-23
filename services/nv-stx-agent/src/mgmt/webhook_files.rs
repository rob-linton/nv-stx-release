//! The storage service's webhook files (CP-001 / S4.23 T2 (b) P1; operator and XO ruling: webhook CA and key delivery
//! is a product route): `PUT /v1/system/config/webhook-files/{webhook_file_name}` (`system.config.webhook_files.put`,
//! node authority, `node.admin`, audit action 162).
//!
//! - **Head** (`session::webhook_files_route`, before a byte of the body is read): node.admin, `Idempotency-Key`, no
//!   query, the name (`nv_stx_config::webhook_file::name_ok`: never `/`, `..`, a NUL or empty). The caller never names
//!   a path; the node derives `<name>.key` or `<name>-ca.pem` directly in the storage service's webhook directory.
//! - **Mutation** ([`WebhookFiles::put`], one at a time). A replay of the (principal, key) answers the first `200`
//!   (another name or body is `ERR_IDEMPOTENCY_KEY_REUSED`); then the body (`kind` and `content_b64` only), the content
//!   ([`check_content`]: a key within the signer's 24-64 bytes; trust anchors of at most 64 KiB that parse as PEM
//!   certificates and that `tls.external` accepts as anchors, exactly storage's `EgressNet::production_from_pem` path);
//!   then the content is staged for the helper (`<staged>/<sha256 hex>`, 0600, temp file, `fsync`, rename, directory
//!   `fsync`); then one batch of its `dep.storage.webhook_file_installed` audit record and the host-journal type
//!   `0x0045` `WebhookFileDelivery` record (in force after its `fdatasync`); then the one privileged step,
//!   [`Install::install`]: the helper's `install_webhook_file`, bound to that record's seq, writes the file 0600, owned
//!   by the storage service account (the agent holds no capability and cannot chown: `CapabilityBoundingSet=` is empty
//!   in `nv-stx-agent.service`). The staged copy is removed after the helper's answer.
//! - **Secrets.** The content and its base64 never reach a log, an audit record, an answer or a problem document: the
//!   audit record and every `tracing` line carry the name, the kind, the SHA-256 and the length only (SEAM-17
//!   INV-MGT-13). The decoded content lives in `Zeroizing` buffers.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nv_stx_config::webhook_file::{
    self as wf, PAYLOAD_VERSION, RECORD_TYPE, WebhookFileDelivery, WebhookFileKind,
};
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::webhook_files::{
    FIELD_CONTENT, FIELD_KIND, PUT_OPERATION, WebhookFileDelivered, b64_std_decode,
};
use nv_stx_types::id::{NodeId, PrincipalId, RequestId};
use zeroize::Zeroizing;

use crate::bootstrap_store::Journal;
use crate::journal::fold::{FoldError, FoldKey, FoldOwner};
use crate::journal::store::PersistPhase;

use super::local::Refusal;
use super::session::Answer;

/// `action` of `dep.storage.webhook_file_installed`: the route's SEAM-17 MGT audit_code 162 (XO number register, 23
/// November 2026), `system.config.webhook_files.put`.
pub(crate) const ACTION_WEBHOOK_FILES_PUT: u32 = 162;
/// The answers kept for replay (SEAM-17 INV-MGT-10); the oldest is forgotten first.
const REPLAYS: usize = 64;

/// What the privileged step came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Installed {
    /// The helper wrote the file.
    Executed,
    /// The helper (or the agent, before the request reached it) refused: nothing was written.
    Refused(ErrorCode),
    /// The helper may have written it; the outcome is unknown (SEAM-20 INV-ERR-13).
    Unknown,
}

/// The one privileged step of a delivery: the helper's `install_webhook_file`, bound to the `0x0045` record at
/// `journal_seq` (production: [`HelperInstall`]; tests: a double that records the request and plays the helper).
pub(crate) trait Install: Send + Sync {
    /// Asks for `record`'s file to be written from its staged copy, bound to the record at `journal_seq`.
    fn install(&self, node: NodeId, journal_seq: u64, record: &WebhookFileDelivery) -> Installed;
}

/// One accepted put: its key, the name and body's SHA-256, and its `200` body.
struct Replay {
    key: (String, String),
    digest: [u8; 32],
    body: Vec<u8>,
}

/// The node's webhook-file deliveries (module doc).
pub(crate) struct WebhookFiles {
    journal: Arc<Mutex<dyn Journal>>,
    /// Where the content is staged for the helper (the card's `nv_stx_config::webhook_file::STAGED_DIR`).
    staged_dir: PathBuf,
    /// Where the helper writes the files (the card's `nv_stx_config::webhook_file::WEBHOOK_DIR`); the answer's path.
    webhook_dir: PathBuf,
    install: Arc<dyn Install>,
    origin: Instant,
    wall_origin_ms: u64,
    /// Held for a whole put: one delivery at a time, so a replay and its first answer never race.
    replays: Mutex<Vec<Replay>>,
}

impl std::fmt::Debug for WebhookFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookFiles").finish_non_exhaustive()
    }
}

/// Why a content is refused: the field, never the value.
fn content_refused() -> Answer {
    Answer::Refused(Refusal::field(FIELD_CONTENT))
}

/// Checks `content` as a file of `kind`, as storage reads it (module doc): a key within the signer's bounds; trust
/// anchors within storage's bound that parse as PEM certificates and build a `tls.external` client configuration.
///
/// # Errors
/// The static rule broken, never a byte of the content.
pub(crate) fn check_content(kind: WebhookFileKind, content: &[u8]) -> Result<(), &'static str> {
    let (lo, hi) = kind.bounds();
    if !(lo..=hi).contains(&content.len()) {
        return Err(match kind {
            WebhookFileKind::Key => "a signing key is 24 to 64 bytes",
            WebhookFileKind::TrustAnchor => "trust anchors are 1 to 65536 bytes",
        });
    }
    if kind == WebhookFileKind::TrustAnchor {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject as _;
        let anchors: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(content)
            .collect::<Result<_, _>>()
            .map_err(|_| "trust anchors that are not PEM certificates")?;
        if anchors.is_empty() {
            return Err("trust anchors that hold no PEM certificate");
        }
        nv_stx_net::tls::client_config(nv_stx_net::tls::ClientTlsPolicy::External, &anchors)
            .map_err(|_| "trust anchors that are not usable anchors")?;
    }
    Ok(())
}

impl WebhookFiles {
    /// The deliveries over `journal`, staging below `staged_dir`, the files in `webhook_dir`, the privileged step
    /// `install`.
    pub(crate) fn new(
        journal: Arc<Mutex<dyn Journal>>,
        staged_dir: PathBuf,
        webhook_dir: PathBuf,
        install: Arc<dyn Install>,
        wall_origin_ms: u64,
    ) -> Self {
        Self {
            journal,
            staged_dir,
            webhook_dir,
            install,
            origin: Instant::now(),
            wall_origin_ms,
            replays: Mutex::new(Vec::new()),
        }
    }

    fn now_unix_ms(&self) -> u64 {
        self.wall_origin_ms
            .saturating_add(u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    /// `PUT /v1/system/config/webhook-files/{name}` after the route's head checks (module doc, "Mutation"); `name`
    /// has passed `name_ok`.
    pub(crate) fn put(
        &self,
        principal: PrincipalId,
        key: &str,
        name: &str,
        body: &[u8],
        request: &RequestId,
    ) -> Answer {
        let refuse = |c: ErrorCode| Answer::Refused(Refusal::problem(c));
        // the name and the body together: one key never writes two files
        let digest = {
            let mut h = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
            h.update(name.as_bytes());
            h.update(&[0]);
            h.update(body);
            let d = h.finish();
            let mut out = [0u8; 32];
            out.copy_from_slice(d.as_ref());
            out
        };
        let idem = (principal.to_text(), key.to_owned());
        let mut replays = match self.replays.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        // SEAM-17 INV-MGT-10: the same key, name and body replay the first answer; another is a conflict
        if let Some(r) = replays.iter().find(|r| r.key == idem) {
            if r.digest != digest {
                return refuse(err::ERR_IDEMPOTENCY_KEY_REUSED);
            }
            return Answer::Replayed(200, r.body.clone());
        }
        let Some((kind, content)) = parse_body(body) else {
            return Answer::Refused(Refusal::field(match body_field(body) {
                Field::Kind => FIELD_KIND,
                Field::Content => FIELD_CONTENT,
            }));
        };
        if let Err(rule) = check_content(kind, &content) {
            // the rule only: never the value
            tracing::debug!(
                f.name = name,
                f.kind = kind.as_str(),
                rule,
                "webhook file: content refused"
            );
            return content_refused();
        }
        let sha256 = {
            let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &content);
            let mut out = [0u8; 32];
            out.copy_from_slice(d.as_ref());
            out
        };
        let record = WebhookFileDelivery {
            name: name.to_owned(),
            kind,
            sha256,
            bytes: u64::try_from(content.len()).unwrap_or(u64::MAX),
        };
        let payload = match wf::encode(&record) {
            Ok(p) => p,
            Err(_) => return content_refused(),
        };
        let Some(file) = kind.file_name(name) else {
            return Answer::Refused(Refusal::field(nv_stx_mgmt_api::webhook_files::FIELD_NAME));
        };
        let sha_hex = record.sha256_hex();
        let staged = self.staged_dir.join(&sha_hex);
        if let Err(e) = stage(&self.staged_dir, &staged, &content) {
            tracing::warn!(f.name = name, f.kind = kind.as_str(), f.sha256 = %sha_hex, error = %e,
                "webhook file: the content could not be staged for the helper; nothing journalled");
            return refuse(mgt::MGT_LOCAL_PERSIST_FAILED);
        }
        drop(content);
        let Some(at) = super::claim_audit::unix_ns(self.now_unix_ms()) else {
            remove_staged(&staged);
            return refuse(err::ERR_INTERNAL);
        };
        let (node, seq) = {
            let Ok(mut journal) = self.journal.lock() else {
                remove_staged(&staged);
                return refuse(mgt::MGT_LOCAL_PERSIST_FAILED);
            };
            let Some(node) = journal.node_id() else {
                remove_staged(&staged);
                return refuse(err::ERR_INTERNAL);
            };
            let audit = match super::claim_audit::in_request(request, || {
                installed_audit_record(node, at, *principal.as_bytes(), &record)
            }) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "webhook file: no audit record");
                    remove_staged(&staged);
                    return refuse(err::ERR_INTERNAL);
                }
            };
            // SEAM-17 INV-MGT-07: the audit record and the record the helper is bound to share one batch, durable
            // before the helper is asked; the 0x0045 record is last, so the batch's seq is its seq
            let batch = vec![audit, (RECORD_TYPE, PAYLOAD_VERSION, payload)];
            match journal.append_batch(&batch) {
                Ok(seq) => (node, seq),
                Err(e) => {
                    tracing::warn!(error = %e, "webhook file: the 0x0045 batch was not journalled");
                    let code = e.code(PersistPhase::Append);
                    remove_staged(&staged);
                    // SEAM-20 INV-ERR-13: the batch may be durable; its audit record holds `request`
                    if code == err::ERR_OUTCOME_UNKNOWN {
                        return Answer::Refused(Refusal::outcome_unknown(
                            super::local::request_reconcile(request),
                        ));
                    }
                    return refuse(code);
                }
            }
        };
        let Ok(node) = NodeId::from_bytes(node) else {
            remove_staged(&staged);
            return refuse(err::ERR_INTERNAL);
        };
        let outcome = self.install.install(node, seq, &record);
        remove_staged(&staged);
        match outcome {
            Installed::Executed => {}
            Installed::Refused(code) => {
                tracing::warn!(f.name = name, f.kind = kind.as_str(), f.sha256 = %sha_hex, f.journal_seq = seq,
                    "webhook file: the helper refused; nothing was written");
                return refuse(code);
            }
            Installed::Unknown => {
                tracing::warn!(f.name = name, f.kind = kind.as_str(), f.sha256 = %sha_hex, f.journal_seq = seq,
                    "webhook file: no helper answer; the outcome is unknown");
                return Answer::Refused(Refusal::outcome_unknown(super::local::request_reconcile(
                    request,
                )));
            }
        }
        tracing::info!(f.name = name, f.kind = kind.as_str(), f.sha256 = %sha_hex, f.bytes = record.bytes,
            f.journal_seq = seq, operation = PUT_OPERATION, "webhook file: delivered to the storage service");
        let Ok(b) = serde_json::to_vec(&WebhookFileDelivered {
            name: name.to_owned(),
            kind: match kind {
                WebhookFileKind::Key => nv_stx_mgmt_api::webhook_files::WebhookFileKind::Key,
                WebhookFileKind::TrustAnchor => {
                    nv_stx_mgmt_api::webhook_files::WebhookFileKind::TrustAnchor
                }
            },
            path: self.webhook_dir.join(file).to_string_lossy().into_owned(),
            sha256: sha_hex,
            bytes: record.bytes,
        }) else {
            return refuse(err::ERR_INTERNAL);
        };
        if replays.len() >= REPLAYS {
            replays.remove(0);
        }
        replays.push(Replay {
            key: idem,
            digest,
            body: b.clone(),
        });
        Answer::Json(200, b)
    }
}

/// Which field a refused body names.
enum Field {
    Kind,
    Content,
}

/// The field a body that [`parse_body`] refused is refused on: `kind` when the kind is missing or not one of the two
/// words (or the body is not the two-member object), else `content_b64`.
fn body_field(body: &[u8]) -> Field {
    let kind_ok = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("kind")
                .and_then(serde_json::Value::as_str)
                .and_then(WebhookFileKind::parse)
        })
        .is_some();
    if kind_ok { Field::Content } else { Field::Kind }
}

/// The body's kind and decoded content (`Zeroizing`); `None` for anything but exactly `{"kind", "content_b64"}` with a
/// known kind and canonical padded standard base64.
fn parse_body(body: &[u8]) -> Option<(WebhookFileKind, Zeroizing<Vec<u8>>)> {
    let put: nv_stx_mgmt_api::webhook_files::WebhookFilePut = serde_json::from_slice(body).ok()?;
    let kind = put.kind.record();
    let text = Zeroizing::new(put.content_b64);
    let content = Zeroizing::new(b64_std_decode(&text)?);
    Some((kind, content))
}

/// Writes `content` as `staged` in `dir` (created 0700 if missing): a temp file `O_CREAT|O_EXCL` 0600 (which never
/// follows a symlink), `fsync`, rename, directory `fsync`.
fn stage(dir: &Path, staged: &Path, content: &[u8]) -> std::io::Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let tmp = staged.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, staged)?;
    std::fs::File::open(dir)?.sync_all()
}

fn remove_staged(staged: &Path) {
    if let Err(e) = std::fs::remove_file(staged)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(error = %e, "webhook file: the staged copy could not be removed");
    }
}

/// The `dep.storage.webhook_file_installed` event of `principal` on `node` at `occurred_unix_ns` for `record`;
/// unencoded. Its details are the name, the kind, the SHA-256 and the length, never the content.
pub(crate) fn installed_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    record: &WebhookFileDelivery,
) -> nv_stx_telemetry::audit::proto::AuditEvent {
    use nv_stx_telemetry::audit::proto::{
        self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: nv_stx_telemetry::audit::kinds::DEP_STORAGE_WEBHOOK_FILE_INSTALLED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: "agent".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: principal.to_vec(),
                realm: "local".into(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: "webhook_file".into(),
            resource_id: vec![],
        }),
        action: ACTION_WEBHOOK_FILES_PUT,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(Details::DepStorageWebhookFileInstalled(
                proto::DepStorageWebhookFileInstalled {
                    common: Some(proto::MgtCommon {
                        origin: proto::MgtOrigin::HttpNode as i32,
                        operation_name: PUT_OPERATION.into(),
                        route_registry_version: 1,
                        accepted_async: false,
                    }),
                    name: record.name.clone(),
                    kind: u32::from(record.kind.code()),
                    sha256: record.sha256.to_vec(),
                    content_len: record.bytes,
                },
            )),
        }),
        ..Default::default()
    }
}

/// The journal record (`0x0100`, schema version, the exact SEAM-18 bytes) of [`installed_event`], under a fresh ID.
fn installed_audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    record: &WebhookFileDelivery,
) -> Result<(u16, u16, Vec<u8>), super::core_audit::CoreAuditError> {
    use super::core_audit::CoreAuditError;
    use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
    let id = nv_stx_types::id::AuditEventId::generate(&mut super::listener::OsEntropy(
        aws_lc_rs::rand::SystemRandom::new(),
    ))
    .map_err(|_| CoreAuditError::Entropy)?;
    let mut ev = installed_event(*id.as_bytes(), node, occurred_unix_ns, principal, record);
    super::claim_audit::stamp_request(&mut ev);
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((crate::journal::store::AUDIT_RECORD, version, bytes))
}

/// Production [`Install`]: the helper's `install_webhook_file` through the SEAM-19 §3.6 queue, bound to the `0x0045`
/// record at `journal_seq`, under the persisted development epoch (read under the packages store's mode lock, as every
/// installation step reads it). A refusal is the helper's registered code (else `DEP_HELPER_REFUSED`); a request
/// provably never with the helper (systemd refused its start, or it is withdrawn from the queue now) is
/// `DEP_HELPER_REFUSED`; no result in time, or one that may be with the helper, is an unknown outcome.
pub(crate) struct HelperInstall {
    packages: Arc<super::package::PackageHost>,
}

impl HelperInstall {
    /// The helper behind `packages`' queue.
    pub(crate) fn new(packages: Arc<super::package::PackageHost>) -> Self {
        Self { packages }
    }
}

impl Install for HelperInstall {
    fn install(&self, node: NodeId, journal_seq: u64, record: &WebhookFileDelivery) -> Installed {
        use nv_stx_config::helper::{self, HelperAction, HelperRequest, Outcome, Waited};
        use nv_stx_errors::{dep, registry};
        let p = &self.packages;
        // SEAM-19 OD-DEP-12: the epoch the helper checks against the persisted one
        let epoch = match p.install_txn(|t| Ok(t.mode.epoch)) {
            Ok(e) => e,
            Err(code) => return Installed::Refused(code),
        };
        let Ok(request_id) = nv_stx_types::id::OperationId::generate(
            &mut super::listener::OsEntropy(aws_lc_rs::rand::SystemRandom::new()),
        ) else {
            return Installed::Refused(err::ERR_INTERNAL);
        };
        let req = HelperRequest {
            request_id,
            node_id: node,
            journal_seq,
            expected_development_epoch: epoch,
            action: HelperAction::InstallWebhookFile {
                service: wf::SERVICE,
                name: record.name.clone(),
                kind: record.kind,
                sha256: record.sha256,
            },
        };
        let (queue, results, wait) = p.helper();
        match helper::submit_watched(queue, results, &req, wait, &mut || p.helper_start_refused()) {
            Ok(Waited::Answered(a)) if a.outcome == Outcome::Executed => Installed::Executed,
            Ok(Waited::Answered(a)) => {
                // the helper's registered code only, else its generic refusal
                let code = a
                    .code
                    .as_deref()
                    .and_then(registry::lookup_name)
                    .map_or(dep::DEP_HELPER_REFUSED, |e| e.code());
                tracing::warn!(f.journal_seq = journal_seq, f.request_id = %request_id,
                    f.transient = a.transient, "webhook file: the helper refused install_webhook_file");
                Installed::Refused(code)
            }
            Ok(Waited::StartRefused(reason)) => {
                tracing::error!(f.request_id = %request_id, reason = %reason,
                    "webhook file: the helper's unit could not start; the request was withdrawn");
                Installed::Refused(dep::DEP_HELPER_REFUSED)
            }
            Ok(Waited::NoResult) => Installed::Unknown,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Installed::Unknown,
            Err(e) => {
                // SEAM-20 INV-ERR-13: a refusal only when the request is provably not with the helper
                let withdrawn = std::fs::remove_file(queue.join(req.file_name())).is_ok();
                tracing::error!(error = %e, withdrawn, "webhook file: the helper request failed");
                if withdrawn {
                    Installed::Refused(dep::DEP_HELPER_REFUSED)
                } else {
                    Installed::Unknown
                }
            }
        }
    }
}

/// The host-journal type `0x0045` fold owner (XO grant: the last record per (name, kind)).
// Store::compact has no service caller yet (owed to the journal wiring, as `DesiredConfigFold`)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct WebhookFileFold;

fn decoded(f: &Frame) -> Result<WebhookFileDelivery, FoldError> {
    wf::decode(&f.payload, f.payload_version)
        .map_err(|_| FoldError::Undecodable("a 0x0045 record does not decode"))
}

/// The (name, kind) a record is keyed by.
fn fold_key(r: &WebhookFileDelivery) -> FoldKey {
    let mut k = vec![r.kind.code()];
    k.extend_from_slice(r.name.as_bytes());
    FoldKey(k)
}

impl FoldOwner for WebhookFileFold {
    fn record_types(&self) -> &'static [u16] {
        &[RECORD_TYPE]
    }

    fn key(&self, f: &Frame) -> Result<Option<FoldKey>, FoldError> {
        // damage is never folded or skipped: a frame that does not decode refuses the compaction
        Ok(Some(fold_key(&decoded(f)?)))
    }

    fn may_drop(&self, superseded: &Frame, kept: &Frame) -> Result<bool, FoldError> {
        Ok(superseded.seq < kept.seq
            && fold_key(&decoded(superseded)?) == fold_key(&decoded(kept)?))
    }

    fn check(&self, full: &[&Frame], folded: &[&Frame]) -> Result<(), FoldError> {
        // the last record per (name, kind) is the same before and after
        let last =
            |frames: &[&Frame]| -> Result<BTreeMap<FoldKey, WebhookFileDelivery>, FoldError> {
                let mut m = BTreeMap::new();
                for f in frames.iter().filter(|f| f.record_type == RECORD_TYPE) {
                    let r = decoded(f)?;
                    m.insert(fold_key(&r), r);
                }
                Ok(m)
            };
        if last(full)? != last(folded)? {
            return Err(FoldError::Refused(
                "the fold would change the last webhook file delivery of a (name, kind)",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn rec(name: &str, kind: WebhookFileKind, b: u8) -> WebhookFileDelivery {
        WebhookFileDelivery {
            name: name.to_owned(),
            kind,
            sha256: [b; 32],
            bytes: 32,
        }
    }

    fn frame(seq: u64, r: &WebhookFileDelivery) -> Frame {
        Frame {
            seq,
            record_type: RECORD_TYPE,
            payload_version: PAYLOAD_VERSION,
            flags: 0,
            payload: wf::encode(r).unwrap(),
        }
    }

    /// The fold owner (XO grant): it keeps the last record per (name, kind). DENY dropping the last of a key, a frame
    /// of another key, or a frame that does not decode; PRESERVE dropping an older one of the same key.
    #[test]
    fn the_fold_keeps_the_last_record_per_name_and_kind() {
        let o = WebhookFileFold;
        assert_eq!(o.record_types(), &[0x0045]);
        assert!(crate::journal::fold::FOLD_ELIGIBLE.contains(&RECORD_TYPE));
        let a1 = frame(3, &rec("hooks", WebhookFileKind::Key, 1));
        let a2 = frame(7, &rec("hooks", WebhookFileKind::Key, 2));
        let b = frame(5, &rec("hooks", WebhookFileKind::TrustAnchor, 3));
        assert_eq!(o.key(&a1).unwrap(), o.key(&a2).unwrap());
        assert_ne!(o.key(&a1).unwrap(), o.key(&b).unwrap());
        assert!(o.may_drop(&a1, &a2).unwrap());
        assert!(!o.may_drop(&a2, &a1).unwrap());
        assert!(!o.may_drop(&a1, &b).unwrap());
        o.check(&[&a1, &b, &a2], &[&b, &a2]).unwrap();
        assert!(o.check(&[&a1, &b, &a2], &[&a1, &b]).is_err());
        assert!(o.check(&[&a1, &b, &a2], &[&a2]).is_err());
        let mut broken = frame(9, &rec("x", WebhookFileKind::Key, 4));
        broken.payload.push(0);
        assert!(o.key(&broken).is_err());
    }

    /// The audit event: the registered kind, action 162, accepted by the SEAM-18 codec, with the digest only.
    #[test]
    fn the_audit_event_encodes_under_its_kind() {
        let r = rec("hooks", WebhookFileKind::Key, 0x33);
        let ev = installed_event(
            [0xa0; 16],
            [0x6e; 16],
            1_762_400_000_000_000_000,
            [7; 16],
            &r,
        );
        let bytes = nv_stx_telemetry::audit::encode(&ev).unwrap();
        let back = nv_stx_telemetry::audit::decode(&bytes).unwrap();
        assert_eq!(
            back.event().kind_code,
            nv_stx_telemetry::audit::kinds::DEP_STORAGE_WEBHOOK_FILE_INSTALLED
        );
        assert_eq!(back.event().action, 162);
    }

    /// The content checks, DENY and ALLOW: a key of 23 or 65 bytes and anchors that are not PEM certificates are
    /// refused; a 24- and a 64-byte key pass.
    #[test]
    fn the_content_is_checked_as_storage_reads_it() {
        assert!(check_content(WebhookFileKind::Key, &[1; 23]).is_err());
        assert!(check_content(WebhookFileKind::Key, &[1; 65]).is_err());
        assert!(check_content(WebhookFileKind::Key, &[1; 24]).is_ok());
        assert!(check_content(WebhookFileKind::Key, &[1; 64]).is_ok());
        assert!(check_content(WebhookFileKind::TrustAnchor, b"").is_err());
        assert!(check_content(WebhookFileKind::TrustAnchor, b"not a pem").is_err());
        assert!(
            check_content(
                WebhookFileKind::TrustAnchor,
                b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
            )
            .is_err(),
            "a PEM block that is no certificate is not an anchor"
        );
        assert!(check_content(WebhookFileKind::TrustAnchor, &vec![b'a'; 65_537]).is_err());
    }
}
