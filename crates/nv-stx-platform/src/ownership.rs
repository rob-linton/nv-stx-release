//! The per-node resource-ownership registry and `OwnershipGuard` (SEAM-26 §3.5, §3.8, §3.9; WP-D0-04 task 8).
//!
//! The smallest slice, for the generic core with zero adapters:
//! - the generic kinds only (`WritableDisk`, `StorageController`, `ClockServo`, SEAM-26's generic-host table);
//! - [`Registry`], a pure state machine over [`ResourceOwnershipRecord`]s: assignment (a second owner of an assigned
//!   resource is a conflict, §3.9 row 1), delegation by the owner only (nv-stx never self-delegates), and a record
//!   generation that moves on every change;
//! - [`OwnershipGuard`] and [`RegistryGuard`]: `check` gives an [`OwnershipProof`] only when the record is
//!   `Assigned` and the actor is its owner or holds an active delegation whose rights cover the action (§3.8);
//!   `revalidate` refuses a proof whose record moved since (`Stale`). No nv-stx actor may `Configure` a clock servo
//!   (§3.8 "Clock");
//! - [`m0_baseline`], the M0 platform-baseline record: the host's clock servo belongs to the platform OS (an owner
//!   without an adapter is legal, §3.4), so nv-stx only observes it.
//!
//! Residuals (owed, not here): the types move to `nv-stx-types` (OD-NVP-19 (b)); the journal codec of `0x80A0`
//! records and the helper's `OwnershipClaim` revalidation against them arrive with the helper's `ProvisionPool` and
//! `MountPool` (SEAM-19 §3.6); errors map to registered `NVP_*` codes (SEAM-20) when those are generated; basis,
//! observation, dispute evidence, scope and audit references of the full §3.5 record.

use std::collections::BTreeMap;
use std::sync::{PoisonError, RwLock};

/// The resource kinds of the generic core (SEAM-26 §3.3; the BlueField-only kinds have no subject here).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformResourceKind {
    /// A data disk a storage pool may claim.
    WritableDisk,
    /// The controller of a writable disk.
    StorageController,
    /// The host's time servo (chrony, ntpsec, linuxptp).
    ClockServo,
}

impl PlatformResourceKind {
    /// The kind's text name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::WritableDisk => "writable-disk",
            Self::StorageController => "storage-controller",
            Self::ClockServo => "clock-servo",
        }
    }
}

/// A resource's identifier within its kind: 1-128 printable ASCII bytes, no space (`nvme1n1`, `system`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceId(String);

impl ResourceId {
    /// The identifier `s`.
    ///
    /// # Errors
    /// [`NvpError::InvalidResource`] for an empty, over-long or non-printable identifier.
    pub fn new(s: &str) -> Result<Self, NvpError> {
        if s.is_empty() || s.len() > 128 || !s.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(NvpError::InvalidResource);
        }
        Ok(Self(s.to_owned()))
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An owner (SEAM-26 §3.4). Ids are never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerId(pub u64);

impl OwnerId {
    /// No owner: only an `Unassigned` record carries it.
    pub const NONE: Self = Self(0);
    /// nv-stx itself.
    pub const NVSTX: Self = Self(1);
    /// The platform OS (an owner without an adapter: nv-stx observes and waits for the operator). SEAM-26 §3.4's
    /// catalogue: 1 nv-stx, 2 operator-manual, 3 platform-os (as `nv_stx_types::platform::OwnerId::PLATFORM_OS`).
    pub const PLATFORM_OS: Self = Self(3);
}

/// A record's state (SEAM-26 §3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnershipState {
    Unassigned,
    Assigned,
    Disputed,
    OwnerUnavailable,
    Releasing,
    Retired,
}

/// The rights a delegation grants (the generic subset of §3.5; `Allocate` and `Operate` have no generic subject).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DelegatedRights {
    Observe,
    Use,
    Own,
}

/// One delegation of a record's owner to another owner (§3.5); only `active` ones count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delegation {
    pub delegate: OwnerId,
    pub rights: DelegatedRights,
    pub active: bool,
}

/// One resource's ownership (the §3.5 record's generic subset).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceOwnershipRecord {
    pub kind: PlatformResourceKind,
    pub resource: ResourceId,
    /// +1 on any change of state, owner or delegation set.
    pub generation: u64,
    pub state: OwnershipState,
    pub owner: OwnerId,
    pub delegations: Vec<Delegation>,
}

/// What an actor wants to do (§3.8; the generic subset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceAction {
    Observe,
    Use,
    Configure,
    Provision,
}

impl ResourceAction {
    /// The least delegated right that covers the action.
    const fn needs(self) -> DelegatedRights {
        match self {
            Self::Observe => DelegatedRights::Observe,
            Self::Use => DelegatedRights::Use,
            Self::Configure | Self::Provision => DelegatedRights::Own,
        }
    }
}

/// Who acts (§3.8 `ActorRef`; role and installation arrive with adapters).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActorRef {
    pub owner: OwnerId,
}

/// Proof that an actor may act on a resource at a record generation (§3.8). It never crosses to the helper, which gets
/// an `OwnershipClaim` built from it (SEAM-19 §3.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnershipProof {
    pub actor: OwnerId,
    pub kind: PlatformResourceKind,
    pub resource: ResourceId,
    /// The record's generation at the check.
    pub generation: u64,
    /// The registry's generation at the check (copied into results and audit, never compared).
    pub registry_generation: u64,
}

/// Why the registry or the guard refused (SEAM-26 §3.9 causes; the registered `NVP_*` codes are owed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvpError {
    /// No assigned record, or the actor is neither the owner nor an active delegate with the rights
    /// (`NVP_NOT_DELEGATED`).
    NotDelegated,
    /// The record moved since the proof (`NVP_OWNERSHIP_STALE`).
    Stale,
    /// A second owner for an assigned resource, or a delegation by someone other than the owner
    /// (`NVP_OWNERSHIP_CONFLICT`).
    Conflict,
    /// A malformed resource identifier.
    InvalidResource,
}

/// A consistent copy of the registry ([`Registry::snapshot`], [`RegistryGuard::snapshot`]): the records and the
/// registry generation, taken under one read lock so they agree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrySnapshot {
    /// The registry generation the records belong to.
    pub registry_generation: u64,
    /// Every record, sorted by (kind name, resource) as byte strings.
    pub records: Vec<ResourceOwnershipRecord>,
}

/// The registry: one record per (kind, resource), and a generation that moves with every change.
#[derive(Debug, Default)]
pub struct Registry {
    records: BTreeMap<(PlatformResourceKind, ResourceId), ResourceOwnershipRecord>,
    generation: u64,
}

impl Registry {
    /// A registry loaded with `records` (for example [`m0_baseline`]); a later duplicate replaces an earlier one.
    pub fn with_records(records: impl IntoIterator<Item = ResourceOwnershipRecord>) -> Self {
        let mut r = Self::default();
        for rec in records {
            r.records.insert((rec.kind, rec.resource.clone()), rec);
            r.generation = r.generation.saturating_add(1);
        }
        r
    }

    /// The registry generation.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The number of records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the registry holds no record.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// A read-only copy of every record and the registry generation they belong to (the management view, SEAM-26
    /// §3.26). The records are sorted by the kind's wire name ([`PlatformResourceKind::name`]) as a byte string, then
    /// by the resource as a byte string: the order comes from the wire text, never from the enum's declaration order.
    pub fn snapshot(&self) -> RegistrySnapshot {
        let mut records: Vec<ResourceOwnershipRecord> = self.records.values().cloned().collect();
        records.sort_by(|a, b| {
            (a.kind.name().as_bytes(), a.resource.as_str().as_bytes())
                .cmp(&(b.kind.name().as_bytes(), b.resource.as_str().as_bytes()))
        });
        RegistrySnapshot {
            registry_generation: self.generation,
            records,
        }
    }

    /// The record of `(kind, resource)`.
    pub fn get(
        &self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
    ) -> Option<&ResourceOwnershipRecord> {
        self.records.get(&(kind, resource.clone()))
    }

    /// Assigns `(kind, resource)` to `owner`: a new or unassigned record becomes `Assigned`; re-assigning the same
    /// owner changes nothing.
    ///
    /// # Errors
    /// [`NvpError::Conflict`] when another owner holds it, or for [`OwnerId::NONE`].
    pub fn assign(
        &mut self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
        owner: OwnerId,
    ) -> Result<&ResourceOwnershipRecord, NvpError> {
        if owner == OwnerId::NONE {
            return Err(NvpError::Conflict);
        }
        let key = (kind, resource.clone());
        let changed = match self.records.get_mut(&key) {
            Some(r) if r.state == OwnershipState::Assigned && r.owner == owner => false,
            Some(r) if r.state == OwnershipState::Unassigned => {
                r.state = OwnershipState::Assigned;
                r.owner = owner;
                r.generation = r.generation.saturating_add(1);
                true
            }
            Some(_) => return Err(NvpError::Conflict),
            None => {
                self.records.insert(
                    key.clone(),
                    ResourceOwnershipRecord {
                        kind,
                        resource: resource.clone(),
                        generation: 1,
                        state: OwnershipState::Assigned,
                        owner,
                        delegations: Vec::new(),
                    },
                );
                true
            }
        };
        if changed {
            self.generation = self.generation.saturating_add(1);
        }
        self.records.get(&key).ok_or(NvpError::NotDelegated)
    }

    /// The owner `granted_by` delegates `rights` on `(kind, resource)` to `delegate` (replacing any delegation to the
    /// same delegate).
    ///
    /// # Errors
    /// [`NvpError::NotDelegated`] with no assigned record; [`NvpError::Conflict`] when `granted_by` is not the owner
    /// (nv-stx never self-delegates) or delegates to itself.
    pub fn delegate(
        &mut self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
        granted_by: OwnerId,
        delegate: OwnerId,
        rights: DelegatedRights,
    ) -> Result<(), NvpError> {
        let r = self
            .records
            .get_mut(&(kind, resource.clone()))
            .filter(|r| r.state == OwnershipState::Assigned)
            .ok_or(NvpError::NotDelegated)?;
        if r.owner != granted_by || delegate == granted_by || delegate == OwnerId::NONE {
            return Err(NvpError::Conflict);
        }
        r.delegations.retain(|d| d.delegate != delegate);
        r.delegations.push(Delegation {
            delegate,
            rights,
            active: true,
        });
        r.generation = r.generation.saturating_add(1);
        self.generation = self.generation.saturating_add(1);
        Ok(())
    }
}

/// The guard every nv-stx action on a platform resource passes (SEAM-26 §3.8, INV-NVP-02).
pub trait OwnershipGuard: Send + Sync {
    /// Ok only if the record is `Assigned` and the actor is the owner, or holds an active delegation whose rights
    /// cover `action` at the current generation. No nv-stx actor may `Configure` a clock servo.
    ///
    /// # Errors
    /// [`NvpError::NotDelegated`] otherwise.
    fn check(
        &self,
        actor: &ActorRef,
        kind: PlatformResourceKind,
        resource: &ResourceId,
        action: ResourceAction,
    ) -> Result<OwnershipProof, NvpError>;

    /// Re-validates a proof held across an operation.
    ///
    /// # Errors
    /// [`NvpError::Stale`] when the record's generation moved or it is no longer `Assigned`.
    fn revalidate(&self, proof: &OwnershipProof) -> Result<(), NvpError>;

    /// The registry generation.
    fn registry_generation(&self) -> u64;
}

/// The guard over a [`Registry`] (the agent's registry host).
#[derive(Debug, Default)]
pub struct RegistryGuard {
    registry: RwLock<Registry>,
}

impl RegistryGuard {
    /// The guard over `registry`.
    pub fn new(registry: Registry) -> Self {
        Self {
            registry: RwLock::new(registry),
        }
    }

    /// Runs `f` with the registry for a change (the management mutations arrive with SEAM-17's routes).
    pub fn update<T>(&self, f: impl FnOnce(&mut Registry) -> T) -> T {
        f(&mut self
            .registry
            .write()
            .unwrap_or_else(PoisonError::into_inner))
    }

    /// Runs `f` with the registry for a read.
    pub fn read<T>(&self, f: impl FnOnce(&Registry) -> T) -> T {
        f(&self.registry.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// [`Registry::snapshot`] under one read lock: the records and the generation agree (the management view).
    pub fn snapshot(&self) -> RegistrySnapshot {
        self.read(Registry::snapshot)
    }
}

impl OwnershipGuard for RegistryGuard {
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
        self.read(|reg| {
            let r = reg
                .get(kind, resource)
                .filter(|r| r.state == OwnershipState::Assigned)
                .ok_or(NvpError::NotDelegated)?;
            let allowed = r.owner == actor.owner
                || r.delegations
                    .iter()
                    .any(|d| d.active && d.delegate == actor.owner && d.rights >= action.needs());
            if !allowed {
                return Err(NvpError::NotDelegated);
            }
            Ok(OwnershipProof {
                actor: actor.owner,
                kind,
                resource: resource.clone(),
                generation: r.generation,
                registry_generation: reg.generation(),
            })
        })
    }

    fn revalidate(&self, proof: &OwnershipProof) -> Result<(), NvpError> {
        self.read(|reg| match reg.get(proof.kind, &proof.resource) {
            Some(r) if r.state == OwnershipState::Assigned && r.generation == proof.generation => {
                Ok(())
            }
            _ => Err(NvpError::Stale),
        })
    }

    fn registry_generation(&self) -> u64 {
        self.read(Registry::generation)
    }
}

/// The M0 platform-baseline record (WP-D0-04 task 8): the host's clock servo (`clock-servo/system`) belongs to the
/// platform OS, so nv-stx observes it and never configures it (SEAM-06 INV-DEP-34: nv-stx never sets the clock).
pub fn m0_baseline() -> Vec<ResourceOwnershipRecord> {
    ResourceId::new("system")
        .map(|resource| {
            vec![ResourceOwnershipRecord {
                kind: PlatformResourceKind::ClockServo,
                resource,
                generation: 1,
                state: OwnershipState::Assigned,
                owner: OwnerId::PLATFORM_OS,
                delegations: vec![Delegation {
                    delegate: OwnerId::NVSTX,
                    rights: DelegatedRights::Observe,
                    active: true,
                }],
            }]
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)] // test module; SEAM-01 §3.11
    use super::*;

    const NV: ActorRef = ActorRef {
        owner: OwnerId::NVSTX,
    };

    fn id(s: &str) -> ResourceId {
        ResourceId::new(s).unwrap()
    }

    fn guard() -> RegistryGuard {
        RegistryGuard::new(Registry::with_records(m0_baseline()))
    }

    /// The M0 baseline: one platform-owned clock servo that nv-stx may observe only.
    #[test]
    fn the_m0_baseline_holds_the_platform_clock_servo() {
        let g = guard();
        assert_eq!(g.read(Registry::len), 1);
        let r = g
            .read(|r| {
                r.get(PlatformResourceKind::ClockServo, &id("system"))
                    .cloned()
            })
            .unwrap();
        assert_eq!(
            (r.owner, r.state),
            (OwnerId::PLATFORM_OS, OwnershipState::Assigned)
        );
        assert!(
            g.check(
                &NV,
                PlatformResourceKind::ClockServo,
                &id("system"),
                ResourceAction::Observe
            )
            .is_ok()
        );
    }

    /// DENY (INV-NVP-02, §3.8 "Clock", §3.9 row 6): nv-stx is refused a configure on the platform's clock servo, a
    /// provision on a disk it was never assigned, and a provision on a disk owned by someone else with only `Use`
    /// delegated to it.
    #[test]
    fn deny_an_action_without_ownership_or_covering_rights() {
        let g = guard();
        assert_eq!(
            g.check(
                &NV,
                PlatformResourceKind::ClockServo,
                &id("system"),
                ResourceAction::Configure
            ),
            Err(NvpError::NotDelegated)
        );
        assert_eq!(
            g.check(
                &NV,
                PlatformResourceKind::WritableDisk,
                &id("nvme1n1"),
                ResourceAction::Provision
            ),
            Err(NvpError::NotDelegated)
        );
        g.update(|r| {
            r.assign(
                PlatformResourceKind::WritableDisk,
                &id("nvme2n1"),
                OwnerId::PLATFORM_OS,
            )
            .unwrap();
            r.delegate(
                PlatformResourceKind::WritableDisk,
                &id("nvme2n1"),
                OwnerId::PLATFORM_OS,
                OwnerId::NVSTX,
                DelegatedRights::Use,
            )
            .unwrap();
        });
        assert_eq!(
            g.check(
                &NV,
                PlatformResourceKind::WritableDisk,
                &id("nvme2n1"),
                ResourceAction::Provision
            ),
            Err(NvpError::NotDelegated)
        );
        // nv-stx never self-delegates, and a second owner of an assigned disk is a conflict
        assert_eq!(
            g.update(|r| r.delegate(
                PlatformResourceKind::WritableDisk,
                &id("nvme2n1"),
                OwnerId::NVSTX,
                OwnerId::NVSTX,
                DelegatedRights::Own
            )),
            Err(NvpError::Conflict)
        );
        assert_eq!(
            g.update(|r| r
                .assign(
                    PlatformResourceKind::WritableDisk,
                    &id("nvme2n1"),
                    OwnerId::NVSTX
                )
                .map(|_| ())),
            Err(NvpError::Conflict)
        );
    }

    /// ALLOW: a disk assigned to nv-stx is provisioned with a proof at its generation, and a delegated `Use` covers a
    /// use.
    #[test]
    fn allow_the_owner_and_a_covering_delegate() {
        let g = guard();
        g.update(|r| {
            r.assign(
                PlatformResourceKind::WritableDisk,
                &id("nvme1n1"),
                OwnerId::NVSTX,
            )
            .unwrap();
            r.assign(
                PlatformResourceKind::WritableDisk,
                &id("nvme2n1"),
                OwnerId::PLATFORM_OS,
            )
            .unwrap();
            r.delegate(
                PlatformResourceKind::WritableDisk,
                &id("nvme2n1"),
                OwnerId::PLATFORM_OS,
                OwnerId::NVSTX,
                DelegatedRights::Use,
            )
            .unwrap();
        });
        let p = g
            .check(
                &NV,
                PlatformResourceKind::WritableDisk,
                &id("nvme1n1"),
                ResourceAction::Provision,
            )
            .unwrap();
        assert_eq!((p.actor, p.generation), (OwnerId::NVSTX, 1));
        assert_eq!(p.registry_generation, g.registry_generation());
        assert!(
            g.check(
                &NV,
                PlatformResourceKind::WritableDisk,
                &id("nvme2n1"),
                ResourceAction::Use
            )
            .is_ok()
        );
        assert!(g.revalidate(&p).is_ok());
    }

    /// A proof goes stale when its record moves (here a delegation added after the check).
    #[test]
    fn a_proof_is_stale_once_its_record_moves() {
        let g = guard();
        g.update(|r| {
            r.assign(
                PlatformResourceKind::WritableDisk,
                &id("nvme1n1"),
                OwnerId::NVSTX,
            )
            .map(|_| ())
        })
        .unwrap();
        let p = g
            .check(
                &NV,
                PlatformResourceKind::WritableDisk,
                &id("nvme1n1"),
                ResourceAction::Provision,
            )
            .unwrap();
        g.update(|r| {
            r.delegate(
                PlatformResourceKind::WritableDisk,
                &id("nvme1n1"),
                OwnerId::NVSTX,
                OwnerId::PLATFORM_OS,
                DelegatedRights::Observe,
            )
        })
        .unwrap();
        assert_eq!(g.revalidate(&p), Err(NvpError::Stale));
    }

    /// The kind names are wire text (the management view's `kind`, SEAM-26 §3.26): a rename fails here.
    #[test]
    fn the_kind_names_are_pinned() {
        assert_eq!(PlatformResourceKind::WritableDisk.name(), "writable-disk");
        assert_eq!(
            PlatformResourceKind::StorageController.name(),
            "storage-controller"
        );
        assert_eq!(PlatformResourceKind::ClockServo.name(), "clock-servo");
    }

    /// The snapshot: records sorted by (kind name, resource) as byte strings, not by the enum's order, with the
    /// generation they belong to; a change moves both together.
    #[test]
    fn the_snapshot_is_sorted_by_wire_text_and_carries_its_generation() {
        let g = guard();
        let s = g.snapshot();
        assert_eq!(s.records, m0_baseline());
        assert_eq!(s.registry_generation, g.registry_generation());
        // enum order is WritableDisk < StorageController < ClockServo; the wire order is the reverse
        for (kind, res) in [
            (PlatformResourceKind::WritableDisk, "nvme1n1"),
            (PlatformResourceKind::WritableDisk, "nvme0n1"),
            (PlatformResourceKind::StorageController, "nvme0"),
        ] {
            g.update(|r| r.assign(kind, &id(res), OwnerId::NVSTX).map(|_| ()))
                .unwrap();
        }
        let s = g.snapshot();
        let got: Vec<_> = s
            .records
            .iter()
            .map(|r| (r.kind.name(), r.resource.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("clock-servo", "system"),
                ("storage-controller", "nvme0"),
                ("writable-disk", "nvme0n1"),
                ("writable-disk", "nvme1n1"),
            ]
        );
        assert_eq!(s.registry_generation, g.registry_generation());
        assert_eq!(s.registry_generation, 4);
        assert_eq!(s, g.read(Registry::snapshot));
    }

    #[test]
    fn resource_ids_are_bounded_printable_ascii() {
        assert!(ResourceId::new("nvme1n1").is_ok());
        for bad in ["", "a b", "é", &"x".repeat(129)] {
            assert_eq!(
                ResourceId::new(bad),
                Err(NvpError::InvalidResource),
                "{bad:?}"
            );
        }
    }
}
