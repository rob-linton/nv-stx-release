//! A role's local guard over the agent's `OwnershipView` (SEAM-26 §3.6, §3.8; SEAM-17 §3.21.1; S4.13 slice 5).
//!
//! The node registry lives in nv-stx-agent. A role (nv-stx-storage for CP-015) holds only the latest view the agent
//! pushed over its supervisor channel: the records with a delegation to that role, each with the record's generation and
//! the delegation's id, version, rights and state. [`ViewGuard`] is the role's [`OwnershipGuard`] over that view: it
//! never grants more than the view states, and a proof is stale once a newer view changed or dropped its entry.
//!
//! - **Who.** Every entry is a delegation to the role's owner ([`ViewGuard::new`]'s `delegate`, nv-stx); any other
//!   actor gets nothing.
//! - **What.** Only an `Active` entry counts; its rights cover the action as the registry's do (`Observe` < `Use` <
//!   `Own`). `Allocate` and `Operate` cover none of the guard's actions (queue allocation is a later slice).
//! - **Clock.** As the registry guard: no nv-stx action beyond observing a clock servo (§3.8 "Clock").

use super::{
    ActorRef, NvpError, OwnerId, OwnershipGuard, OwnershipProof, PlatformResourceKind,
    ResourceAction, ResourceId,
};

/// The rights of one view entry (§3.5 `DelegatedRights`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewRights {
    /// Observe only.
    Observe,
    /// Exclusive use of a function or device by the role.
    Use,
    /// Queue or mirror allocation up to `quota` (not a guard action in this slice).
    Allocate {
        /// The allocation bound (not 0).
        quota: u32,
    },
    /// Allowlisted lifecycle operations (not a guard action in this slice).
    Operate,
    /// Ownership-level rights (CP-014's disks).
    Own,
}

/// The state of one view entry's delegation (§3.5; `Revoked` delegations are never in a view).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewState {
    /// It counts.
    Active,
    /// Revoked by the owner (or its record left `Assigned`); the role drains, fences and releases it, and it counts
    /// for nothing meanwhile.
    Revoking,
}

/// One record with a delegation to the role (SEAM-17 §3.21.1 `OwnerRefEntry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewEntry {
    /// The resource kind.
    pub kind: PlatformResourceKind,
    /// The resource within its kind.
    pub resource: ResourceId,
    /// The record's owner.
    pub owner: OwnerId,
    /// The record's generation.
    pub generation: u64,
    /// The delegation's id.
    pub delegation_id: u32,
    /// The delegation's version.
    pub delegation_version: u32,
    /// The delegation's rights.
    pub rights: ViewRights,
    /// The delegation's state.
    pub state: ViewState,
}

/// The role's guard over one view (module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewGuard {
    delegate: OwnerId,
    registry_generation: u64,
    entries: Vec<ViewEntry>,
}

impl ViewGuard {
    /// The guard of `delegate` (the role's owner) over the view of `registry_generation` holding `entries`. A later
    /// duplicate `(kind, resource)` is never looked at: the first one decides (the SCC check refuses duplicates first).
    #[must_use]
    pub const fn new(delegate: OwnerId, registry_generation: u64, entries: Vec<ViewEntry>) -> Self {
        Self {
            delegate,
            registry_generation,
            entries,
        }
    }

    /// The entry of `(kind, resource)`, whatever its state.
    #[must_use]
    pub fn entry(&self, kind: PlatformResourceKind, resource: &ResourceId) -> Option<&ViewEntry> {
        self.entries
            .iter()
            .find(|e| e.kind == kind && &e.resource == resource)
    }

    /// Every entry, in the view's order.
    #[must_use]
    pub fn entries(&self) -> &[ViewEntry] {
        &self.entries
    }
}

/// Whether an entry's rights cover `action` (the registry's order: `Observe` < `Use` < `Own`).
const fn covers(rights: ViewRights, action: ResourceAction) -> bool {
    // `Allocate` and `Operate` cover none of the generic actions (the queue-allocation claim is a later slice)
    matches!(
        (rights, action),
        (ViewRights::Own, _)
            | (
                ViewRights::Use,
                ResourceAction::Observe | ResourceAction::Use
            )
            | (ViewRights::Observe, ResourceAction::Observe)
    )
}

impl OwnershipGuard for ViewGuard {
    fn check(
        &self,
        actor: &ActorRef,
        kind: PlatformResourceKind,
        resource: &ResourceId,
        action: ResourceAction,
    ) -> Result<OwnershipProof, NvpError> {
        // §3.8 "Clock": no nv-stx action exists on the clock servo beyond observing it
        if actor.owner == OwnerId::NVSTX
            && kind == PlatformResourceKind::ClockServo
            && action != ResourceAction::Observe
        {
            return Err(NvpError::NotDelegated);
        }
        // SEAM-26 INV-NVP-02: the role acts only under an Active delegation to it whose rights cover the action
        let e = self
            .entry(kind, resource)
            .filter(|e| {
                actor.owner == self.delegate
                    && e.state == ViewState::Active
                    && covers(e.rights, action)
            })
            .ok_or(NvpError::NotDelegated)?;
        Ok(OwnershipProof {
            actor: actor.owner,
            kind,
            resource: resource.clone(),
            generation: e.generation,
            registry_generation: self.registry_generation,
        })
    }

    fn revalidate(&self, proof: &OwnershipProof) -> Result<(), NvpError> {
        match self.entry(proof.kind, &proof.resource) {
            Some(e)
                if proof.actor == self.delegate
                    && e.state == ViewState::Active
                    && e.generation == proof.generation =>
            {
                Ok(())
            }
            _ => Err(NvpError::Stale),
        }
    }

    fn registry_generation(&self) -> u64 {
        self.registry_generation
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)] // test module; SEAM-01 §3.11
    use super::*;

    const NV: ActorRef = ActorRef {
        owner: OwnerId::NVSTX,
    };

    fn entry(rights: ViewRights, state: ViewState, generation: u64) -> ViewEntry {
        ViewEntry {
            kind: PlatformResourceKind::NetworkFunction,
            resource: ResourceId::new("fn/0000:03:00.0").unwrap(),
            owner: OwnerId::PLATFORM_OS,
            generation,
            delegation_id: 4,
            delegation_version: 1,
            rights,
            state,
        }
    }

    fn fn0() -> ResourceId {
        ResourceId::new("fn/0000:03:00.0").unwrap()
    }

    /// CT-NVP-04 (view half). DENY: no entry, a Revoking entry, rights that do not cover Use, another actor. ALLOW: an
    /// Active Use entry gives a proof at the entry's and the view's generations.
    #[test]
    fn the_view_guard_grants_only_an_active_covering_delegation_to_its_role() {
        let k = PlatformResourceKind::NetworkFunction;
        let empty = ViewGuard::new(OwnerId::NVSTX, 5, vec![]);
        assert_eq!(
            empty.check(&NV, k, &fn0(), ResourceAction::Use),
            Err(NvpError::NotDelegated)
        );
        for (rights, state) in [
            (ViewRights::Use, ViewState::Revoking),
            (ViewRights::Observe, ViewState::Active),
            (ViewRights::Allocate { quota: 4 }, ViewState::Active),
            (ViewRights::Operate, ViewState::Active),
        ] {
            let g = ViewGuard::new(OwnerId::NVSTX, 5, vec![entry(rights, state, 2)]);
            assert_eq!(
                g.check(&NV, k, &fn0(), ResourceAction::Use),
                Err(NvpError::NotDelegated),
                "{rights:?} {state:?}"
            );
        }
        let g = ViewGuard::new(
            OwnerId::NVSTX,
            5,
            vec![entry(ViewRights::Use, ViewState::Active, 2)],
        );
        let other = ActorRef {
            owner: OwnerId::PLATFORM_OS,
        };
        assert_eq!(
            g.check(&other, k, &fn0(), ResourceAction::Use),
            Err(NvpError::NotDelegated)
        );
        assert_eq!(
            g.check(&NV, k, &fn0(), ResourceAction::Configure),
            Err(NvpError::NotDelegated)
        );
        let proof = g.check(&NV, k, &fn0(), ResourceAction::Use).unwrap();
        assert_eq!((proof.generation, proof.registry_generation), (2, 5));
        assert_eq!(g.revalidate(&proof), Ok(()));
        assert_eq!(g.registry_generation(), 5);
        assert_eq!(g.entry(k, &fn0()).map(|e| e.delegation_id), Some(4));
    }

    /// A proof is stale under a newer view whose entry moved, went Revoking or left.
    #[test]
    fn a_proof_is_stale_under_a_view_that_moved_its_entry() {
        let k = PlatformResourceKind::NetworkFunction;
        let g = ViewGuard::new(
            OwnerId::NVSTX,
            5,
            vec![entry(ViewRights::Use, ViewState::Active, 2)],
        );
        let proof = g.check(&NV, k, &fn0(), ResourceAction::Use).unwrap();
        for newer in [
            ViewGuard::new(
                OwnerId::NVSTX,
                6,
                vec![entry(ViewRights::Use, ViewState::Active, 3)],
            ),
            ViewGuard::new(
                OwnerId::NVSTX,
                6,
                vec![entry(ViewRights::Use, ViewState::Revoking, 2)],
            ),
            ViewGuard::new(OwnerId::NVSTX, 6, vec![]),
        ] {
            assert_eq!(newer.revalidate(&proof), Err(NvpError::Stale));
        }
        // the same entry under a newer registry generation (another record moved) keeps the proof
        let same = ViewGuard::new(
            OwnerId::NVSTX,
            7,
            vec![entry(ViewRights::Use, ViewState::Active, 2)],
        );
        assert_eq!(same.revalidate(&proof), Ok(()));
    }
}
