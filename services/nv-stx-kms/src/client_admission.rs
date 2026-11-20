//! The `kms.local` client's admission (SEAM-13 §3.10 rule 2, §3.15; SEAM-15 §3.12; SEAM-22 INV-KMS-39): every `HELLO`
//! carries the client's signed SEAM-13 kind-2 service decision in `admission_result`, and [`verify`] checks it in full
//! before the session reads any state or answers any `REQUEST`:
//!
//! - **signature**: exactly one of the configured admission-signer member keys verifies it (SEAM-13 OD-ID-30 (a));
//! - **trust domain and cluster**: this KMS's own (`values.admission.trust_domain`, `values.admission.cluster_id`);
//! - **audience**: [`KMS_AUDIENCE`] (`kms`) is listed (a `peers`-only decision is refused);
//! - **kind**: a service decision (kind 2); a device decision binds no key and is refused (INV-ID-08);
//! - **mode**: a development decision only in a `dev-*` trust domain (INV-ID-17), as storage checks its own;
//! - **bound key**: key 33 equals SHA-256 of the SPKI of the client leaf of *this* TLS session, which the session
//!   computes from the handshake ([`nv_stx_identity::peer_binding::leaf_spki_sha256`]), never a value the client sends;
//! - **expiry**: on the session's time, the wall-clock ± 1 s stand-in for SEAM-06 trusted time
//!   ([`crate::session::qualified_now`], upper edge; owed with the SEAM-06 time source);
//! - **revocation**: no revocation feed reaches the session path yet, so no decision is revoked here (storage's
//!   `NotConfigured` case); the feed check is owed. A lease still never outlives the decision: the session's
//!   `admission_expires` is the decision's `not_after_ms`, which `decide_lease` re-checks at every request;
//! - **subject**: the decision's role must host the HELLO's key role (a storage decision for the `storage`,
//!   `backup-worker` and `audit-reader` roles storage hosts, an lb decision for `lb`; SEAM-15 OD-KEY-19 (a)), and its
//!   node must be the HELLO's node.
//!
//! The session's admission ID and generation are the verified decision's (`common.admission_id`, `common.generation`).
//!
//! **Member keys** come from the admission-signers file `values.admission.signers` (`--admission-signers`): the
//! SEAM-13 §3.15a `signers.cbor` format storage and the lb read as `identity.files.admission_signers`, decoded by its one
//! loader (`nv_stx_identity::decision::signers::decode_admission_signers`). That file is an unsigned development trust
//! root, accepted only for a `dev-*` trust domain (INV-ID-56); its trust domain and cluster must be this KMS's own, or
//! the start is refused. The file holds public keys only; the configuration still carries no secret
//! ([`crate::config`]).
//!
//! **Only in a development KMS bed build.** SEAM-13 §3.15a and INV-ID-56: no production build contains the unsigned
//! decoder. The file loader is compiled only with this package's non-default feature [`SIGNERS_FEATURE`]
//! (`dev-admission-signers`, which enables `nv-stx-identity/bed-files`), which only the bed kit build enables
//! (`tools/bench/s120/build-x86-kit.sh`); `default` and `generic` never do. A build without it refuses a start that
//! names all three inputs (exit 78, the message names the missing feature). Everything after the load ([`verify`],
//! [`Admission::Ready`]) holds plain member keys and compiles in every build; a product KMS will fill them from the
//! signed §3.4 trust bundle instead (owed).
//!
//! **Fail closed.** The three inputs are given together or not at all (otherwise the start is refused, exit 78). With
//! none, the start goes on, one error line says why, and every `HELLO` is refused `DENIED_ADMISSION`: no session is
//! ever admitted on an unverified decision. Every refusal is the same `SESSION_ERROR` `DENIED_ADMISSION` with no
//! detail; only the local log names the reason (never the decision's bytes).

use std::path::{Path, PathBuf};

#[cfg(feature = "dev-admission-signers")]
use nv_stx_identity::decision::signers::{SIGNERS_FILE_CAP, decode_admission_signers};
use nv_stx_identity::decision::{
    DecisionError, DecisionKind, MemberKey, VerifyContext, verify_decision,
};
use nv_stx_identity::names::is_dev_trust_domain;
use nv_stx_kms_proto::registry::KmsClientRole;
use nv_stx_types::generation::AdmissionGeneration;
use nv_stx_types::id::{AdmissionId, ClusterId, NodeId};
use nv_stx_types::topology::ServiceRole;

use crate::admin::{AdminArgs, hex16};
#[cfg(feature = "dev-admission-signers")]
use crate::serve::read_input;

/// The audience a `kms.local` client's decision must list (SEAM-13 §3.10 key 13).
pub(crate) const KMS_AUDIENCE: &str = "kms";
/// The package feature that compiles the admission-signers file loader (module docs); named by the refusal of a build
/// without it.
#[cfg_attr(feature = "dev-admission-signers", allow(dead_code))]
pub(crate) const SIGNERS_FEATURE: &str = "dev-admission-signers";
/// One admission-signer member key: its member ID and uncompressed SEC 1 P-256 public point.
pub(crate) type MemberKeyBytes = ([u8; 16], [u8; 65]);
/// A trust domain is 1..=255 bytes of printable ASCII (as `values.admin.trust_domain`).
const TRUST_DOMAIN_MAX: usize = 255;

/// The admission inputs as configured (module docs), unparsed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AdmissionArgs {
    /// The admission-signers file.
    pub(crate) signers: Option<PathBuf>,
    /// This KMS's trust domain.
    pub(crate) trust_domain: Option<String>,
    /// This KMS's cluster ID (32 lowercase hex digits).
    pub(crate) cluster_id: Option<String>,
}

/// The parsed inputs [`verify`] checks against (public keys and names only).
#[derive(Debug, Clone)]
pub(crate) struct AdmissionInputs {
    trust_domain: String,
    cluster_id: [u8; 16],
    /// The admission-signer member keys, owned (never the bed-only file type, so every build compiles [`verify`]).
    members: Vec<MemberKeyBytes>,
    require_production: bool,
}

/// Whether `kms.local` clients can be admitted at all.
#[derive(Debug, Clone)]
pub(crate) enum Admission {
    /// Every input is present and well formed.
    Ready(AdmissionInputs),
    /// No admission inputs are configured: every `HELLO` is refused (fail closed).
    NotConfigured,
}

#[cfg(test)]
impl Admission {
    /// Test only: `Ready` from member keys the test already holds (its fixture signer's), never from a signers file, so
    /// the session tests run in every build. The inputs follow the loader's rule for `require_production`.
    pub(crate) fn ready_from_keys(
        trust_domain: &str,
        cluster_id: [u8; 16],
        members: Vec<MemberKeyBytes>,
    ) -> Admission {
        Admission::Ready(AdmissionInputs {
            trust_domain: trust_domain.to_owned(),
            cluster_id,
            members,
            require_production: !is_dev_trust_domain(trust_domain),
        })
    }
}

/// Loads the admission inputs (module docs). None configured gives [`Admission::NotConfigured`] and one error line;
/// a partial, malformed or inconsistent set is `Err` (exit 78), and so is a complete set in a build without
/// [`SIGNERS_FEATURE`]. `admin`'s trust domain and cluster, where given, must be the same KMS's.
pub(crate) fn load(a: &AdmissionArgs, admin: &AdminArgs) -> Result<Admission, String> {
    let (signers, trust_domain, cluster_id) = match (&a.signers, &a.trust_domain, &a.cluster_id) {
        (None, None, None) => {
            // SEAM-22 INV-KMS-39: without signers no decision can be verified, so none is ever accepted
            tracing::error!(
                code = "ID_ADMISSION_MISSING",
                "kms.local: no admission signers configured (admission.signers, admission.trust_domain, \
                 admission.cluster_id): every HELLO is refused"
            );
            return Ok(Admission::NotConfigured);
        }
        (Some(s), Some(t), Some(c)) => (s, t, c),
        _ => {
            return Err(
                "`admission.signers`, `admission.trust_domain` and `admission.cluster_id` are given together or \
                 not at all"
                    .to_owned(),
            );
        }
    };
    if trust_domain.is_empty()
        || trust_domain.len() > TRUST_DOMAIN_MAX
        || !trust_domain.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("`admission.trust_domain` must be 1-255 printable characters".to_owned());
    }
    let cluster = ClusterId::from_bytes(hex16("admission.cluster_id", cluster_id)?)
        .map_err(|_| "`admission.cluster_id` is not a cluster ID".to_owned())?;
    // one KMS, one identity: the KmsAdmin inputs, where given, name the same domain and cluster
    if admin
        .trust_domain
        .as_ref()
        .is_some_and(|t| t != trust_domain)
    {
        return Err("`admission.trust_domain` differs from `admin.trust_domain`".to_owned());
    }
    if let Some(c) = &admin.cluster_id
        && hex16("admin.cluster_id", c)? != *cluster.as_bytes()
    {
        return Err("`admission.cluster_id` differs from `admin.cluster_id`".to_owned());
    }
    let members = read_signers_file(signers, trust_domain, &cluster)?;
    tracing::info!(
        trust_domain = trust_domain.as_str(),
        members = members.len(),
        audience = KMS_AUDIENCE,
        clock = "wall-clock stand-in",
        revocation = "no feed (owed)",
        "kms.local admission check configured"
    );
    Ok(Admission::Ready(AdmissionInputs {
        trust_domain: trust_domain.clone(),
        cluster_id: *cluster.as_bytes(),
        members,
        // SEAM-13 INV-ID-17: a development decision only in a dev-* domain, as storage checks its own
        require_production: !is_dev_trust_domain(trust_domain),
    }))
}

/// Reads and decodes the SEAM-13 §3.15a signers file (a development KMS bed build only, module docs): its trust domain
/// and cluster must be this KMS's own.
#[cfg(feature = "dev-admission-signers")]
fn read_signers_file(
    path: &Path,
    trust_domain: &str,
    cluster: &ClusterId,
) -> Result<Vec<MemberKeyBytes>, String> {
    let cap = u64::try_from(SIGNERS_FILE_CAP).unwrap_or(u64::MAX);
    let bytes = read_input(path, cap, false)?;
    // SEAM-13 INV-ID-56: the unsigned signers file is a development trust root (dev-* only, checked by its decoder)
    let file = decode_admission_signers(&bytes).map_err(|e| format!("`admission.signers`: {e}"))?;
    if file.trust_domain() != trust_domain || file.cluster_id() != cluster.as_bytes() {
        return Err(
            "`admission.signers` names another trust domain or cluster than `admission.trust_domain` and \
             `admission.cluster_id`"
                .to_owned(),
        );
    }
    file.member_keys()
        .iter()
        .map(|k| {
            let key = <[u8; 65]>::try_from(k.public_key)
                .map_err(|_| "`admission.signers`: a member key is not 65 bytes".to_owned())?;
            Ok((k.member_id, key))
        })
        .collect()
}

/// A build without [`SIGNERS_FEATURE`] contains no signers-file decoder (SEAM-13 §3.15a, INV-ID-56: no production
/// build contains the unsigned decoder), so a start that names the file is refused (exit 78), never started without
/// the check it asked for.
#[cfg(not(feature = "dev-admission-signers"))]
fn read_signers_file(
    _path: &Path,
    _trust_domain: &str,
    _cluster: &ClusterId,
) -> Result<Vec<MemberKeyBytes>, String> {
    // SEAM-13 INV-ID-56: the unsigned development trust root is compiled only into a development KMS bed build
    Err(format!(
        "`admission.signers` needs an nv-stx-kms built with the feature `{SIGNERS_FEATURE}` (development KMS bed \
         builds only, SEAM-13 §3.15a INV-ID-56); this build contains no admission-signers file decoder"
    ))
}

/// What a `HELLO` is checked against: the session's own facts, never values the client chose beyond the HELLO fields.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Presented<'a> {
    /// `HELLO.admission_result`.
    pub(crate) decision: &'a [u8],
    /// SHA-256 of the SPKI of the client leaf of this TLS session.
    pub(crate) client_spki_sha256: [u8; 32],
    /// The HELLO's key role.
    pub(crate) role: KmsClientRole,
    /// The HELLO's node.
    pub(crate) node: NodeId,
    /// The session's time, Unix milliseconds (module docs).
    pub(crate) now_ms: u64,
}

/// A decision that passed [`verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Verified {
    pub(crate) admission: AdmissionId,
    pub(crate) generation: AdmissionGeneration,
    /// The SEAM-02 role the decision admits.
    pub(crate) role: ServiceRole,
    pub(crate) not_after_ms: u64,
}

/// Why a `HELLO`'s admission was refused (logged locally only; the client sees `DENIED_ADMISSION`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// No admission inputs are configured.
    NotConfigured,
    /// SEAM-13 §3.10 rule 2 refused the decision.
    Decision(DecisionError),
    /// The decision's role does not host the HELLO's key role.
    RoleMismatch,
    /// The decision names another node than the HELLO.
    NodeMismatch,
    /// An all-zero admission ID or generation, or a role code SEAM-02 does not know.
    Invalid,
}

/// Whether a decision admitting `admitted` covers the HELLO key role `role` (module docs "subject").
const fn hosts(admitted: ServiceRole, role: KmsClientRole) -> bool {
    matches!(
        (admitted, role),
        (
            ServiceRole::Storage,
            KmsClientRole::Storage | KmsClientRole::BackupWorker | KmsClientRole::AuditReader
        ) | (ServiceRole::Lb, KmsClientRole::Lb)
    )
}

impl Admission {
    /// This KMS's trust domain, when the admission inputs are configured.
    pub(crate) fn trust_domain(&self) -> Option<&str> {
        match self {
            Admission::Ready(i) => Some(&i.trust_domain),
            Admission::NotConfigured => None,
        }
    }
}

/// The audience a KMS member's decision must list to be accepted on `kms.peer` (SEAM-13 §3.10 key 19; a `kms`-only
/// decision is refused there, as a `peers`-only one is on `kms.local`).
pub(crate) const PEER_AUDIENCE: &str = "peers";

/// A peer's decision that passed [`verify_peer`]: the facts SEAM-22 §3.13 check 2 reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerVerified {
    /// The decision's admission (key 3).
    pub(crate) admission_id: [u8; 16],
    /// The SPKI the decision admits (key 33), equal to the session's peer leaf's (checked here).
    pub(crate) subject_spki_sha256: [u8; 32],
    /// The decision admits role `kms` (key 31).
    pub(crate) role_kms: bool,
}

/// Verifies a KMS member's `PEER_HELLO`/`PEER_HELLO_ACK` `admission_result` as [`verify`] does a client's (module docs:
/// exactly one signer key, this KMS's trust domain and cluster, kind 2, a development decision only in a `dev-*`
/// domain, expiry on `now_ms`), with the audience [`PEER_AUDIENCE`] and key 33 bound to `peer_spki_sha256`, the SPKI of
/// the peer leaf of *this* TLS session (SEAM-13 INV-ID-08, SEAM-22 INV-KMS-39). The role is reported, never assumed:
/// SEAM-22 §3.13 check 2 refuses a decision for another role than `kms`. Nothing is cached. The revocation-feed check
/// is a placeholder that passes only in a `dev-*` trust domain: in any other every decision is refused
/// `Decision(Revoked)` until the feed reaches this path (S5.7 slice 5 / feed wiring).
///
/// # Errors
/// [`Refused`], naming why.
pub(crate) fn verify_peer(
    admission: &Admission,
    decision: &[u8],
    peer_spki_sha256: [u8; 32],
    now_ms: u64,
) -> Result<PeerVerified, Refused> {
    let Admission::Ready(inputs) = admission else {
        return Err(Refused::NotConfigured);
    };
    let keys: Vec<MemberKey<'_>> = inputs
        .members
        .iter()
        .map(|(member_id, public_key)| MemberKey {
            member_id: *member_id,
            public_key,
        })
        .collect();
    // SEAM-22 INV-KMS-09: no revocation feed reaches the peer path yet (owed: S5.7 slice 5 / feed wiring, the feed of
    // seams 06 and 13 on the session path). The placeholder passes only when this KMS's own trust domain is dev-*; in
    // any other it reads every decision as revoked, so a key-release path never fails open. (kms.local's `verify` keeps
    // the same placeholder as on main, unchanged here.)
    let dev_domain = is_dev_trust_domain(&inputs.trust_domain);
    let no_feed = move |_: &[u8; 16], _: u64| !dev_domain;
    let ctx = VerifyContext {
        trust_domain: &inputs.trust_domain,
        cluster_id: inputs.cluster_id,
        audience: PEER_AUDIENCE,
        expected_kind: DecisionKind::Service,
        now_ms,
        member_keys: &keys,
        require_production: inputs.require_production,
        is_revoked: &no_feed,
        // SEAM-22 INV-KMS-39: bound to the leaf this TLS session proved, never a bearer decision
        presented_spki_sha256: Some(peer_spki_sha256),
    };
    let v = verify_decision(decision, &ctx).map_err(Refused::Decision)?;
    let service = v
        .decision
        .service
        .as_ref()
        .ok_or(Refused::Decision(DecisionError::WrongKind))?;
    let role_kms = u16::try_from(service.role)
        .ok()
        .and_then(|c| ServiceRole::from_code(c).ok())
        == Some(ServiceRole::Kms);
    Ok(PeerVerified {
        admission_id: v.decision.common.admission_id,
        subject_spki_sha256: service.service_key_spki_sha256,
        role_kms,
    })
}

/// Verifies a `HELLO`'s admission decision (module docs), in full, every call; nothing is cached.
///
/// # Errors
/// [`Refused`], naming why.
pub(crate) fn verify(admission: &Admission, p: &Presented<'_>) -> Result<Verified, Refused> {
    let Admission::Ready(inputs) = admission else {
        return Err(Refused::NotConfigured);
    };
    let keys: Vec<MemberKey<'_>> = inputs
        .members
        .iter()
        .map(|(member_id, public_key)| MemberKey {
            member_id: *member_id,
            public_key,
        })
        .collect();
    // no revocation feed reaches the session path yet (module docs): nothing is revoked here
    let never = |_: &[u8; 16], _: u64| false;
    let ctx = VerifyContext {
        trust_domain: &inputs.trust_domain,
        cluster_id: inputs.cluster_id,
        audience: KMS_AUDIENCE,
        expected_kind: DecisionKind::Service,
        now_ms: p.now_ms,
        member_keys: &keys,
        require_production: inputs.require_production,
        is_revoked: &never,
        // SEAM-13 INV-ID-08: the key this TLS session proved, never a bearer decision (also SEAM-22 INV-KMS-39)
        presented_spki_sha256: Some(p.client_spki_sha256),
    };
    let v = verify_decision(p.decision, &ctx).map_err(Refused::Decision)?;
    let service = v
        .decision
        .service
        .as_ref()
        .ok_or(Refused::Decision(DecisionError::WrongKind))?;
    let role = u16::try_from(service.role)
        .ok()
        .and_then(|c| ServiceRole::from_code(c).ok())
        .ok_or(Refused::Invalid)?;
    if !hosts(role, p.role) {
        return Err(Refused::RoleMismatch);
    }
    let c = &v.decision.common;
    if c.node_id != *p.node.as_bytes() {
        return Err(Refused::NodeMismatch);
    }
    Ok(Verified {
        admission: AdmissionId::from_bytes(c.admission_id).map_err(|_| Refused::Invalid)?,
        generation: AdmissionGeneration::new(c.generation).ok_or(Refused::Invalid)?,
        role,
        not_after_ms: c.not_after_ms,
    })
}
