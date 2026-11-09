//! Storage's own admission "now" (SEAM-13 §3.10 rule 2 re-run at a given time): the pure check a recovery context's
//! "admitted now" answer comes from, so an instance whose own decision expired or was revoked mints nothing.
//!
//! [`admitted_at`] is pure: the decision bytes, the verify inputs, a time and a revocation source; no clock, no I/O, no
//! cache. The bed's wrapper (`acceptor::OwnAdmission`) supplies the bed clock and the running feed's view; a product
//! path (P3) supplies SEAM-06 trusted time and its own feed. [`verify_with_feed`] is the feed rule shared with the
//! acceptor's check of the lb's decision.
#![cfg_attr(
    not(feature = "bed-config-source"),
    allow(dead_code, reason = "the only caller today is the bed's crash replay")
)]

use nv_stx_identity::decision::{
    DecisionError, DecisionKind, MemberKey, VerifiedDecision, VerifyContext, verify_decision,
};
use nv_stx_identity::revocation::RevocationView;
use nv_stx_types::context::AdmissionRef;
use nv_stx_types::generation::AdmissionGeneration;
use nv_stx_types::id::{AdmissionId, NodeId};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

/// The audience every service-peer decision lists (SEAM-13 §3.15a).
pub(crate) const PEER_AUDIENCE: &str = "peers";

/// Why a decision read against the revocation feed was refused.
#[derive(Debug)]
pub(crate) enum FeedChecked {
    /// §3.16 rule 3: the feed holds no snapshot yet, or its last message is older than the bound.
    Stale,
    /// The decision itself, the feed's entries applied (`DecisionError::Revoked` for an installed entry).
    Refused(DecisionError),
}

/// SEAM-13 §3.16 rule 3, then the feed's entries, on ONE clock reading `now_ms`: the acceptor's rule for the lb's
/// decision, and [`admitted_at`]'s for storage's own.
///
/// # Errors
/// [`FeedChecked`].
pub(crate) fn verify_with_feed(
    view: &RevocationView,
    max_staleness_ms: u64,
    now_ms: u64,
    bytes: &[u8],
    ctx: &VerifyContext<'_>,
) -> Result<VerifiedDecision, FeedChecked> {
    // SEAM-13 INV-ID-10: a feed not installed or not caught up refuses (fail closed), never admits on old knowledge
    if view.is_fresh(now_ms, max_staleness_ms) {
        view.verify_decision(bytes, ctx)
            .map_err(FeedChecked::Refused)
    } else {
        Err(FeedChecked::Stale)
    }
}

/// Where [`admitted_at`]'s revocation knowledge comes from.
#[derive(Clone, Copy)]
pub(crate) enum Revocation<'a> {
    /// No feed is configured: the check is expiry and signature only (see [`admitted_at`]).
    NotConfigured,
    /// Whether `(admission_id, generation)` is revoked at the caller's current feed generation.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "P3's product path passes its feed generation's check; the bed passes its feed view"
        )
    )]
    ById(&'a dyn Fn(&[u8; 16], u64) -> bool),
    /// A configured feed's view and its §3.16 rule 3 bound ([`verify_with_feed`]).
    Feed {
        view: &'a RevocationView,
        max_staleness_ms: u64,
    },
}

/// What the instance's own decision is verified against (storage's own trust inputs).
#[derive(Clone, Copy)]
pub(crate) struct OwnInputs<'a> {
    pub(crate) trust_domain: &'a str,
    pub(crate) cluster_id: [u8; 16],
    /// The current admission-signer member keys.
    pub(crate) member_keys: &'a [MemberKey<'a>],
    /// SHA-256 of the SPKI of the instance's own leaf: the key the decision binds (key 33).
    pub(crate) presented_spki_sha256: Option<[u8; 32]>,
    /// A development decision is refused (P3a: a product identity outside a `dev-*` domain; the bed's is false).
    pub(crate) require_production: bool,
}

/// Why the instance's own admission is not current at the time asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotAdmitted {
    /// The decision's `not_after_ms` has passed.
    Expired,
    /// The revocation source covers it.
    Revoked,
    /// A configured feed is not installed yet or is stale (§3.16 rule 3).
    FeedStale,
    /// Any other refusal: the signature, the signers, the bound key, the role or an all-zero ID.
    Invalid,
}

impl NotAdmitted {
    /// The reason's log name.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::FeedStale => "feed stale",
            Self::Invalid => "invalid",
        }
    }
}

/// The storage instance's admission if its signed `decision_bytes` verify at `now_ms` (§3.10 rule 2, in full, every
/// call; nothing cached) as a Storage service decision bound to its own key, under `revocation`.
///
/// # Errors
/// [`NotAdmitted`], naming why.
pub(crate) fn admitted_at(
    decision_bytes: &[u8],
    inputs: &OwnInputs<'_>,
    now_ms: u64,
    revocation: Revocation<'_>,
) -> Result<AdmissionRef, NotAdmitted> {
    let never = |_: &[u8; 16], _: u64| false;
    let ctx = VerifyContext {
        trust_domain: inputs.trust_domain,
        cluster_id: inputs.cluster_id,
        audience: PEER_AUDIENCE,
        expected_kind: DecisionKind::Service,
        now_ms,
        member_keys: inputs.member_keys,
        // SEAM-13 INV-ID-17: a development decision only in a dev-* domain (the bed's signers are one)
        require_production: inputs.require_production,
        is_revoked: match revocation {
            Revocation::ById(f) => f,
            Revocation::NotConfigured | Revocation::Feed { .. } => &never,
        },
        presented_spki_sha256: inputs.presented_spki_sha256,
    };
    let refused = |e: DecisionError| match e {
        DecisionError::Expired => NotAdmitted::Expired,
        DecisionError::Revoked => NotAdmitted::Revoked,
        _ => NotAdmitted::Invalid,
    };
    let v =
        match revocation {
            // SEAM-13 INV-ID-56: no revocation feed configured (a bed has none unless S4.17 (a1) runs): the check is
            // expiry and signature only
            Revocation::NotConfigured | Revocation::ById(_) => {
                verify_decision(decision_bytes, &ctx).map_err(refused)?
            }
            // SEAM-13 INV-ID-10: a revoked decision or a feed not installed or stale refuses (fail closed)
            Revocation::Feed {
                view,
                max_staleness_ms,
            } => verify_with_feed(view, max_staleness_ms, now_ms, decision_bytes, &ctx).map_err(
                |e| match e {
                    FeedChecked::Stale => NotAdmitted::FeedStale,
                    FeedChecked::Refused(e) => refused(e),
                },
            )?,
        };
    if !v
        .decision
        .service
        .as_ref()
        .is_some_and(|s| s.role == u64::from(ServiceRole::Storage.code()))
    {
        return Err(NotAdmitted::Invalid);
    }
    let c = &v.decision.common;
    Ok(AdmissionRef {
        admission: AdmissionId::from_bytes(c.admission_id).map_err(|_| NotAdmitted::Invalid)?,
        generation: AdmissionGeneration::new(c.generation).ok_or(NotAdmitted::Invalid)?,
        service: ServiceInstanceRef {
            node: NodeId::from_bytes(c.node_id).map_err(|_| NotAdmitted::Invalid)?,
            role: ServiceRole::Storage,
        },
    })
}
