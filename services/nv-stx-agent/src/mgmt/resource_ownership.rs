//! `PATCH /v1/system/nodes/{node_id}/resource-ownership` (S4.13 slice 5b; SEAM-17 §3.12, SEAM-26 §3.26) and the
//! `OwnershipView` storage gets over the SCC (SEAM-17 §3.21.1).
//!
//! - **The change.** One change per request, at node.admin only, self only (the concealed 404 for another node), with
//!   `Idempotency-Key` (400 missing or malformed) and `If-Match` on the registry generation the GET's `ETag` names (428
//!   missing; 412 several or stale). The body is `nv_stx_mgmt_api::ownership::parse_change`'s: `assign` a `fn/` or
//!   `sf/` selector to an owner, or `delegate` rights on one to a grantee for the record's owner (the administrator
//!   records the owner's grant, SEAM-26 §3.6: nv-stx never grants itself). `release`, `transfer`, `revoke`, `resolve`
//!   and the `allocate`/`operate` rights are refused `ERR_FEATURE_PLANNED` (501), never a silent success. A change the
//!   registry refuses (a second owner, no assigned record, a disputed one) is `ERR_FAILED_PREREQUISITE` (the `NVP_*`
//!   codes are not generated yet). The answer is the GET's view after the change with the new `ETag`.
//! - **Profile.** The function kinds are the `bluefield` profile's (SEAM-26 §3.31): a node with no topology source
//!   answers 503, a `generic-host` node `ERR_UNSUPPORTED`.
//! - **In memory.** The registry is the agent process's memory (`lifecycle::serve`, loaded with the M0 baseline): a
//!   restart forgets every change, and so do the replays kept here. The host-journal records (`0x80A0`-`0x80A3`) and
//!   their audit are a later slice.
//! - **The view.** [`scc_view`] is the registry's delegations to nv-stx, one `OwnerRefEntry` per record; it is pushed to
//!   storage after each change that moved the registry generation ([`OwnershipPush`]), when the storage launch is held,
//!   and before each capability query.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::err;
use nv_stx_mgmt_api::ownership::{ChangeRefusal, OwnershipChange, parse_change};
use nv_stx_mgmt_api::scc::{self, OwnerRefEntry, OwnershipView};
use nv_stx_platform::ownership::{
    DelegatedRights, NvpError, OwnerId, OwnershipState, PlatformResourceKind, RegistrySnapshot,
    ResourceId,
};
use nv_stx_types::platform::{PlatformResourceKind as KindCode, Selector};

use super::local::{ClaimHost, Headers, Refusal};
use super::session::Answer;

/// Replays held at most; the oldest goes first.
const MAX_REPLAYS: usize = 256;

/// Where a moved registry is sent: storage's SCC (`cluster_session::SupervisorStorageScc`). The push reads the
/// registry's current snapshot itself and never blocks the caller.
pub(crate) trait OwnershipPush: Send + Sync {
    /// The registry moved; send storage the view of its current snapshot.
    fn ownership_changed(&self);
}

struct Replay {
    /// (principal, Idempotency-Key)
    key: (String, String),
    /// Salted SHA-256 of the If-Match value and the body.
    digest: [u8; 32],
    body: Vec<u8>,
    tag: String,
}

/// The PATCH's replays and the push after a change (module docs "In memory").
pub(crate) struct Changes {
    salt: [u8; 32],
    seen: Mutex<VecDeque<Replay>>,
    push: Option<Arc<dyn OwnershipPush>>,
}

impl Changes {
    /// No replay yet, under a fresh salt; `None` when the CSPRNG fails.
    pub(crate) fn new() -> Option<Self> {
        use aws_lc_rs::rand::SecureRandom;
        let mut salt = [0u8; 32];
        aws_lc_rs::rand::SystemRandom::new().fill(&mut salt).ok()?;
        Some(Self {
            salt,
            seen: Mutex::new(VecDeque::new()),
            push: None,
        })
    }

    /// The changes pushing to `push` after each one that moved the registry.
    pub(crate) fn with_push(mut self, push: Option<Arc<dyn OwnershipPush>>) -> Self {
        self.push = push;
        self
    }

    fn digest(&self, if_match: &str, body: &[u8]) -> [u8; 32] {
        let mut b = Vec::with_capacity(self.salt.len() + if_match.len() + 1 + body.len());
        b.extend_from_slice(&self.salt);
        b.extend_from_slice(if_match.as_bytes());
        b.push(0);
        b.extend_from_slice(body);
        nv_stx_package::sha256(&b)
    }
}

/// The SCC `OwnershipView` of `snap`: every delegation to nv-stx on an assigned record (an active one `STATE_ACTIVE`,
/// a revoking one `STATE_REVOKING`), in the snapshot's order. `None` when it cannot be sent whole (more than
/// `MAX_VIEW_ENTRIES`, an owner beyond the wire's range, generation 0): never a partial view.
pub(crate) fn scc_view(snap: &RegistrySnapshot) -> Option<OwnershipView> {
    let mut entries = Vec::new();
    for r in &snap.records {
        // SEAM-26 INV-NVP-02: only an assigned record's delegation grants anything; others are left out (grant nothing)
        if r.state != OwnershipState::Assigned {
            continue;
        }
        for d in r
            .delegations
            .iter()
            .filter(|d| d.delegate == OwnerId::NVSTX)
        {
            entries.push(OwnerRefEntry {
                kind: u32::from(r.kind.code()),
                resource: r.resource.as_str().as_bytes().to_vec(),
                owner: u32::try_from(r.owner.0).ok()?,
                generation: r.generation,
                delegation_id: d.id,
                delegation_version: d.version,
                rights: match d.rights {
                    DelegatedRights::Observe => scc::RIGHTS_OBSERVE,
                    DelegatedRights::Use => scc::RIGHTS_USE,
                    DelegatedRights::Own => scc::RIGHTS_OWN,
                },
                quota: 0,
                state: if d.active {
                    scc::STATE_ACTIVE
                } else {
                    scc::STATE_REVOKING
                },
            });
        }
    }
    let view = OwnershipView {
        registry_generation: snap.registry_generation,
        entries,
    };
    match scc::check_ownership_view(&view) {
        Ok(()) => Some(view),
        Err(e) => {
            tracing::warn!(refusal = %e, "the ownership view cannot be sent whole; storage keeps the one it holds");
            None
        }
    }
}

/// The kind and resource of a `fn/` or `sf/` selector (the only kinds this slice changes).
fn function_kind(resource: &str) -> Result<(PlatformResourceKind, ResourceId), Refusal> {
    let sel = Selector::parse(resource).map_err(|_| Refusal::field("resource"))?;
    let kind = if KindCode::NetworkFunction.admits(&sel) {
        PlatformResourceKind::NetworkFunction
    } else if KindCode::SubFunction.admits(&sel) {
        PlatformResourceKind::SubFunction
    } else {
        return Err(Refusal::field("resource"));
    };
    let id = ResourceId::new(sel.as_str()).map_err(|_| Refusal::field("resource"))?;
    Ok((kind, id))
}

/// One registry step of a parsed change.
#[derive(Clone, Copy)]
enum Step {
    Assign(OwnerId),
    Delegate(OwnerId, DelegatedRights),
}

/// The record a change names and the step on it; the refusal for a selector or kind word that does not fit.
fn plan(change: &OwnershipChange) -> Result<(PlatformResourceKind, ResourceId, Step), Refusal> {
    match change {
        OwnershipChange::Assign {
            kind,
            resource,
            owner,
        } => {
            let (k, id) = function_kind(resource)?;
            // the kind word must name the selector's kind
            if k.name() != kind {
                return Err(Refusal::field("kind"));
            }
            Ok((k, id, Step::Assign(OwnerId(*owner))))
        }
        OwnershipChange::Delegate {
            resource,
            grantee,
            rights,
        } => {
            let (k, id) = function_kind(resource)?;
            let rights = match rights.as_str() {
                "observe" => DelegatedRights::Observe,
                "use" => DelegatedRights::Use,
                "own" => DelegatedRights::Own,
                _ => return Err(Refusal::field("rights")),
            };
            Ok((k, id, Step::Delegate(OwnerId(*grantee), rights)))
        }
    }
}

/// The registry's refusal as the route's problem (module docs "The change").
fn registry_refusal(e: NvpError) -> Refusal {
    match e {
        NvpError::InvalidResource => Refusal::field("resource"),
        NvpError::NotDelegated | NvpError::Stale | NvpError::Conflict | NvpError::Disputed => {
            Refusal::problem(err::ERR_FAILED_PREREQUISITE)
        }
    }
}

/// `PATCH /v1/system/nodes/{node_id}/resource-ownership` (module docs).
pub(crate) fn update(
    params: &[(&str, &str)],
    roles: &[&str],
    headers: &Headers,
    body: &[u8],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    // SEAM-14 INV-AUZ-13: node.admin only (the row's roles); read-only and operator are refused before anything else
    let own = match super::session::own_node(params, roles, v, host) {
        Ok(own) => own,
        Err(a) => return a,
    };
    let key = match super::package::idempotency_key_of(headers) {
        Ok(k) => k,
        Err(r) => return refuse(r),
    };
    // SEAM-17 INV-MGT-11: never blind: If-Match on the registry generation the GET's ETag names
    let if_match = match headers.all("if-match").as_slice() {
        [] => return refuse(Refusal::problem(err::ERR_PRECONDITION_REQUIRED)),
        [t] => (*t).to_owned(),
        _ => return refuse(Refusal::problem(err::ERR_REVISION_CONFLICT)),
    };
    let changes = &host.ownership_changes;
    let idem = (v.principal_id.to_text(), key);
    let digest = changes.digest(&if_match, body);
    // SEAM-17 INV-MGT-10: the same key and request replay the first answer; another request under it is a conflict
    if let Some(a) = replayed(changes, &idem, &digest) {
        return a;
    }
    let Some(registry) = host.ownership.as_ref() else {
        return refuse(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let change = match parse_change(body) {
        Ok(c) => c,
        Err(ChangeRefusal::Planned) => return refuse(Refusal::problem(err::ERR_FEATURE_PLANNED)),
        Err(ChangeRefusal::Field(f)) => return refuse(Refusal::field(f)),
    };
    // the function kinds are the bluefield profile's (SEAM-26 §3.31)
    match host.topology.as_ref().map(|t| t.deployment_profile) {
        None => return refuse(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE)),
        Some(nv_stx_package::DeploymentProfile::GenericHost) => {
            return refuse(Refusal::problem(err::ERR_UNSUPPORTED));
        }
        Some(nv_stx_package::DeploymentProfile::Bluefield) => {}
    }
    let (kind, resource, step) = match plan(&change) {
        Ok(p) => p,
        Err(r) => return refuse(r),
    };
    // the If-Match check and the change are one step under the registry's write lock
    let outcome = registry.update(|r| {
        let before = r.generation();
        if if_match != format!("\"{before}\"") {
            return Err(Refusal::problem(err::ERR_REVISION_CONFLICT));
        }
        let applied = match step {
            Step::Assign(owner) => r.assign(kind, &resource, owner).map(drop),
            Step::Delegate(grantee, rights) => {
                // the grant is the record owner's, recorded by the administrator (SEAM-26 §3.6); nv-stx never grants
                // itself (the registry refuses a delegate equal to the owner)
                let owner = r
                    .get(kind, &resource)
                    .filter(|rec| rec.state == OwnershipState::Assigned)
                    .map(|rec| rec.owner);
                match owner {
                    Some(owner) => r.delegate(kind, &resource, owner, grantee, rights),
                    None => Err(NvpError::NotDelegated),
                }
            }
        };
        applied.map_err(registry_refusal)?;
        Ok((before, r.snapshot()))
    });
    let (before, snap) = match outcome {
        Ok(x) => x,
        Err(r) => return refuse(r),
    };
    let view = super::session::ownership_view(own, &snap);
    let tag = format!("\"{}\"", view.registry_generation);
    let Ok(out) = serde_json::to_vec(&view) else {
        return refuse(Refusal::problem(err::ERR_INTERNAL));
    };
    remember(changes, idem, digest, &out, &tag);
    tracing::info!(
        change = match change {
            OwnershipChange::Assign { .. } => "assign",
            OwnershipChange::Delegate { .. } => "delegate",
        },
        kind = kind.name(),
        resource = %resource.as_str(),
        registry_generation = snap.registry_generation,
        "resource ownership changed (in memory)"
    );
    if snap.registry_generation != before
        && let Some(p) = changes.push.as_ref()
    {
        p.ownership_changed();
    }
    Answer::Tagged(200, out, tag)
}

/// The replay of `idem` under `digest`: the first answer, or the reuse conflict; `None` for a new key.
fn replayed(changes: &Changes, idem: &(String, String), digest: &[u8; 32]) -> Option<Answer> {
    let seen = changes.seen.lock().unwrap_or_else(PoisonError::into_inner);
    let r = seen.iter().find(|r| &r.key == idem)?;
    if &r.digest != digest {
        return Some(Answer::Refused(Refusal::problem(
            err::ERR_IDEMPOTENCY_KEY_REUSED,
        )));
    }
    Some(Answer::ReplayedTagged(200, r.body.clone(), r.tag.clone()))
}

fn remember(changes: &Changes, key: (String, String), digest: [u8; 32], body: &[u8], tag: &str) {
    let mut seen = changes.seen.lock().unwrap_or_else(PoisonError::into_inner);
    if seen.len() >= MAX_REPLAYS {
        seen.pop_front();
    }
    seen.push_back(Replay {
        key,
        digest,
        body: body.to_vec(),
        tag: tag.to_owned(),
    });
}
