//! `GET /v1/recovery/evidence` on `agent.recovery.local` (SEAM-17 §3.19 Evidence row; WP-D1-18 slice 2, rulings
//! D118c-E1..E9). [`super::socket`] verifies the recovery session; [`evidence`] runs the standing check
//! ([`super::login::standing_session`], the one `GET /v1/recovery` runs) and then reads each section from the
//! agent's existing in-process state:
//!
//! - **journal:** the journal's own state ([`super::policy::RecoveryHost::journal_facts`]): writable, audit tier, last
//!   committed seq, live frame count, state share.
//! - **identity:** the node ID and the development-mode state machine's mode and epoch ([`crate::devmode::DevMode::state`]).
//! - **floors:** the current `0x8013 IdentityFloors` through the floor store's own `load`
//!   ([`crate::devmode::DevMode::floors`]).
//! - **providers:** the services list's provider entries ([`crate::mgmt::session::host_services`]), each with the
//!   artifact digest of its instance's latest installation record (none while it has none), and the latest `0x8032`
//!   record of every hosted instance that has one (state, generation, artifact, failure code), read from the journal's
//!   frames ([`crate::mgmt::installations::indexed_records`]).
//! - **pending_operations:** the operations store's non-terminal records
//!   ([`crate::mgmt::package::PackageHost::pending_operations`]); the core upgrade is not wired into the agent yet, so
//!   its sub-section is `ERR_FEATURE_PLANNED`.
//! - **last_admission:** the agent has no admission record or accessor: `ERR_FEATURE_PLANNED`.
//!
//! A source that cannot be read makes only its own section `available: false` with a registered reason; the answer is
//! still 200 (SEAM-19 INV-DEP-44). Read-only: no journal write and no audit (a read, like `GET /v1/recovery`). No
//! section carries key bytes, a token, a nonce, a seal or a file path (E7).

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{err, id};
use nv_stx_identity::floors::{FloorError, IdentityFloors};
use nv_stx_mgmt_api::recovery::{
    CorruptOperation, EvidenceSection, FloorsEvidence, IdentityEvidence, InstallationEvidence,
    JournalEvidence, PendingOperation, PendingOperationsEvidence, ProviderEvidence,
    ProvidersEvidence, RecoveryEvidence, RoleAdmissionFloor, StateShareEvidence,
};

use super::login::{Reply, now_ms, standing_session, tier_name};
use crate::mgmt::local::{ClaimHost, Refusal};

/// The prefix of a provider process's service name (SEAM-19 §3.2 `nv-stx-provider@<instance>`).
const PROVIDER_SERVICE_PREFIX: &str = "nv-stx-provider@";

fn journal(host: &ClaimHost) -> EvidenceSection<JournalEvidence> {
    let Some(j) = host.recovery.journal_facts() else {
        tracing::warn!("recovery evidence: the host journal's lock is poisoned");
        return EvidenceSection::unavailable(err::ERR_DEPENDENCY_UNAVAILABLE);
    };
    EvidenceSection::Available(JournalEvidence {
        writable: j.writable,
        audit_tier: tier_name(j.audit_tier).to_owned(),
        last_seq: j.last_seq.to_string(),
        live_records: j.live_records.to_string(),
        state_share: j.state_share.map(|(used, budget)| StateShareEvidence {
            used_bytes: used.to_string(),
            budget_bytes: budget.to_string(),
        }),
    })
}

fn identity(host: &ClaimHost) -> EvidenceSection<IdentityEvidence> {
    // SEAM-17 INV-MGT-34: no state machine is no mode, never an assumed `production`
    let Some(dev) = host.devmode.as_ref() else {
        return EvidenceSection::unavailable(err::ERR_DEPENDENCY_UNAVAILABLE);
    };
    let s = dev.state();
    EvidenceSection::Available(IdentityEvidence {
        node_id: host.node.to_text(),
        mode: s.mode.as_str().to_owned(),
        development_epoch: s.epoch.get().to_string(),
    })
}

fn floors_view(f: &IdentityFloors) -> FloorsEvidence {
    let mut role_admission: Vec<RoleAdmissionFloor> = f
        .roles()
        .map(|(role, generation)| RoleAdmissionFloor {
            role_code: role.code(),
            generation: generation.get().to_string(),
        })
        .collect();
    role_admission.sort_by_key(|r| r.role_code);
    FloorsEvidence {
        node_id: f.node_id.to_text(),
        cluster_id: f.cluster_id.as_ref().map(|c| c.to_text()),
        key_epoch: f.key_epoch.get().to_string(),
        mk_fingerprint: f.mk_fingerprint.to_string(),
        development_epoch: f.development_epoch.get().to_string(),
        mode: f.mode.as_str().to_owned(),
        trust_bundle_generation: f
            .trust_bundle_generation
            .as_ref()
            .map(|g| g.get().to_string()),
        revocation_feed_generation: f
            .revocation_feed_generation
            .as_ref()
            .map(|g| g.get().to_string()),
        role_admission,
    }
}

fn floors(host: &ClaimHost) -> EvidenceSection<FloorsEvidence> {
    let Some(dev) = host.devmode.as_ref() else {
        return EvidenceSection::unavailable(err::ERR_DEPENDENCY_UNAVAILABLE);
    };
    let e = match dev.floors() {
        Ok(f) => return EvidenceSection::Available(floors_view(&f)),
        Err(e) => e,
    };
    tracing::warn!(error = %e, "recovery evidence: the identity floors were not read");
    // SEAM-13 INV-ID-12: a latched rollback is reported as such, never as fresh or empty floors
    let code = match e {
        FloorError::Rollback { .. } | FloorError::Immutable { .. } => id::ID_FLOOR_ROLLBACK,
        _ => err::ERR_DEPENDENCY_UNAVAILABLE,
    };
    EvidenceSection::unavailable(code)
}

/// The latest `0x8032` record of each hosted instance, in instance order, from the journal's in-memory frames (no
/// provider, broker or TiKV call). `Err` when the journal or the operations store cannot be read, or a record does not
/// decode: the section is then unavailable, never an empty list.
fn installations(host: &ClaimHost) -> Result<Vec<InstallationEvidence>, nv_stx_errors::ErrorCode> {
    let packages = host
        .packages
        .as_ref()
        .ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    packages.install_txn(|t| {
        if t.ops.unreadable() {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        }
        let mut latest = std::collections::BTreeMap::new();
        for (_, r) in crate::mgmt::installations::indexed_records(t.journal.frames())? {
            // S2.7 3e B1: a plugin installation's record is no hosted instance's, so it is not a provider's evidence
            if let Some(h) = r.instance.hosted() {
                latest.insert(h.as_str(), r);
            }
        }
        Ok(latest
            .into_values()
            .map(|r| InstallationEvidence {
                installation_id: r.installation_id.to_text(),
                instance: r.instance.as_str().to_owned(),
                artifact_digest: nv_stx_types::ArtifactDigest(r.artifact).to_string(),
                generation: r.generation.to_string(),
                state: r.state.name().to_owned(),
                dep_code: r.dep_code,
            })
            .collect())
    })
}

pub(crate) fn providers(host: &ClaimHost) -> EvidenceSection<ProvidersEvidence> {
    let installations = match installations(host) {
        Ok(i) => i,
        Err(code) => {
            tracing::warn!(code = ?code.name(), "recovery evidence: the installation records were not read");
            return EvidenceSection::unavailable(code);
        }
    };
    let providers = crate::mgmt::session::host_services(host)
        .into_iter()
        .filter(|s| s.service.starts_with(PROVIDER_SERVICE_PREFIX))
        .map(|s| {
            let instance = &s.service[PROVIDER_SERVICE_PREFIX.len()..];
            let release = installations
                .iter()
                .find(|i| i.instance == instance)
                .map(|i| i.artifact_digest.clone());
            ProviderEvidence {
                name: s.service,
                release,
                state: s.state,
            }
        })
        .collect();
    EvidenceSection::Available(ProvidersEvidence {
        providers,
        installations,
    })
}

/// The snake_case wire name of a serde enum value (`OperationKind`, `OperationState`).
fn wire_name(v: impl serde::Serialize) -> Option<String> {
    serde_json::to_value(v)
        .ok()
        .and_then(|j| j.as_str().map(str::to_owned))
}

pub(crate) fn pending_operations(host: &ClaimHost) -> EvidenceSection<PendingOperationsEvidence> {
    let Some(packages) = host.packages.as_ref() else {
        return EvidenceSection::unavailable(err::ERR_DEPENDENCY_UNAVAILABLE);
    };
    let Ok((records, corrupt)) = packages.pending_operations() else {
        tracing::warn!("recovery evidence: the operations store is unreadable");
        return EvidenceSection::unavailable(err::ERR_DEPENDENCY_UNAVAILABLE);
    };
    let mut operations = Vec::with_capacity(records.len());
    for r in records {
        let (Some(kind), Some(state)) = (wire_name(r.kind), wire_name(r.state)) else {
            return EvidenceSection::unavailable(err::ERR_INTERNAL);
        };
        operations.push(PendingOperation {
            kind,
            id: r.operation_id.to_text(),
            state,
        });
    }
    // SEAM-19 INV-DEP-44: a corrupt operation is listed by id with its marker (never its payload), so the evidence
    // never hides it behind `available: true`
    let corrupt_count = corrupt.len().to_string();
    let corrupt_operations = corrupt
        .into_iter()
        .map(|id| CorruptOperation {
            id: id.to_text(),
            corrupt: true,
        })
        .collect();
    EvidenceSection::Available(PendingOperationsEvidence {
        operations,
        corrupt_operations,
        corrupt_count,
        // SEAM-17 INV-MGT-34: the core upgrade path is not wired into the agent, so its state is planned, never "none"
        core_upgrade: EvidenceSection::unavailable(err::ERR_FEATURE_PLANNED),
    })
}

/// `GET /v1/recovery/evidence` for the verified recovery session `v`. Not audited (a read).
pub(crate) fn evidence(host: &ClaimHost, v: &VerifiedSession) -> Reply {
    let (_, session) = match standing_session(host, v) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Ok(collected_at) = host.wall(now_ms(host)) else {
        return Reply::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    let body = RecoveryEvidence {
        node_id: host.node.to_text(),
        collected_at,
        session,
        journal: journal(host),
        identity: identity(host),
        floors: floors(host),
        providers: providers(host),
        pending_operations: pending_operations(host),
        // SEAM-17 INV-MGT-34: the agent holds no admission record; never an invented one
        last_admission: EvidenceSection::unavailable(err::ERR_FEATURE_PLANNED),
    };
    serde_json::to_vec(&body).map_or_else(
        |_| Reply::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Reply::Json(200, b),
    )
}
