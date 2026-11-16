//! The per-node resource-ownership registry and `OwnershipGuard` (SEAM-26 §3.5, §3.8, §3.9; WP-D0-04 task 8).
//!
//! The smallest slice, for the generic core with zero adapters:
//! - the generic kinds (`WritableDisk`, `StorageController`, `ClockServo`, SEAM-26's generic-host table), and the
//!   `bluefield`-profile `NetworkFunction`, `SubFunction` and `QueueAllocation` for CP-015's device claims (§3.8);
//! - [`Registry`], a pure state machine over [`ResourceOwnershipRecord`]s: assignment (a second owner of an assigned
//!   resource is a conflict, §3.9 row 1), delegation by the owner only (nv-stx never self-delegates), and a record
//!   generation that moves on every change; and the §3.5/§3.7 transitions: revocation (`Active` → `Revoking`, then
//!   `Revoked` only on the delegate's release with DMA fenced), release (`Assigned` → `Releasing` → `Unassigned`),
//!   transfer (`Releasing` → `Assigned` to a new owner, one generation step, only once every delegation is released)
//!   and dispute (`Disputed`, cleared only by an administrator who names the owner and records the competitor fenced);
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

// SEAM-26 INV-NVP-02: a role's guard over the agent's OwnershipView (§3.6, §3.8; S4.13 slice 5)
pub mod view;

/// The resource kinds the registry holds (SEAM-26 §3.3): the generic core's three, and the `bluefield`-profile
/// function and queue kinds CP-015 claims at device open (§3.8, §3.31: no subject on a generic host). The other
/// BlueField kinds have no subject here yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformResourceKind {
    /// A data disk a storage pool may claim.
    WritableDisk,
    /// The controller of a writable disk.
    StorageController,
    /// The host's time servo (chrony, ntpsec, linuxptp).
    ClockServo,
    /// One PF or VF (`fn/<bdf>`; `bluefield` profile).
    NetworkFunction,
    /// One SF (`sf/<bdf>/<sfnum>`; `bluefield` profile).
    SubFunction,
    /// The NIC or RDMA queue budget on one function (`q/<fn-or-sf>/<qclass>`; `bluefield` profile).
    QueueAllocation,
}

impl PlatformResourceKind {
    /// The kind's text name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::WritableDisk => "writable-disk",
            Self::StorageController => "storage-controller",
            Self::ClockServo => "clock-servo",
            Self::NetworkFunction => "network-function",
            Self::SubFunction => "sub-function",
            Self::QueueAllocation => "queue-allocation",
        }
    }

    /// The kind of a SEAM-26 §3.2 registry code ([`Self::code`]'s inverse); `None` for a code this registry holds no
    /// subject of.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x0020 => Some(Self::NetworkFunction),
            0x0021 => Some(Self::SubFunction),
            0x0022 => Some(Self::QueueAllocation),
            0x0030 => Some(Self::WritableDisk),
            0x0031 => Some(Self::StorageController),
            0x0040 => Some(Self::ClockServo),
            _ => None,
        }
    }

    /// The SEAM-26 §3.2 registry code, equal to `nv_stx_types::platform::PlatformResourceKind::code` of the same kind.
    pub const fn code(self) -> u16 {
        match self {
            Self::NetworkFunction => 0x0020,
            Self::SubFunction => 0x0021,
            Self::QueueAllocation => 0x0022,
            Self::WritableDisk => 0x0030,
            Self::StorageController => 0x0031,
            Self::ClockServo => 0x0040,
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

/// One delegation of a record's owner to another owner (§3.5); only `active` ones count. The §3.5 delegation states
/// map onto it: `Active` is `active`, `Revoking` is a listed delegation with `active == false` (revoked by the owner,
/// or its record left `Assigned`; the delegate still draining), and `Revoked` is terminal: the delegation leaves the record when the delegate reports
/// its release ([`Registry::release_delegation`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delegation {
    /// §3.5 `DelegationId`: drawn by the registry from one counter, so never reused (S4.13 slice 5: the SCC
    /// `OwnerRefEntry.delegation_id` and the claimed device's ownership carry it).
    pub id: u32,
    /// §3.5 delegation version: 1 at the grant, +1 on any change of its rights (a re-grant to the same delegate).
    pub version: u32,
    pub delegate: OwnerId,
    pub rights: DelegatedRights,
    pub active: bool,
}

/// What lets a transfer take the resource from its old owner (§3.7, INV-NVP-01): the old owner confirmed its release,
/// or an administrator recorded the old owner removed and fenced. A transfer names one; there is no other way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferBasis {
    /// The old owner confirmed the release.
    ReleaseConfirmed,
    /// An administrator recorded the old owner removed and fenced.
    OldOwnerFenced,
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
    /// §3.5 row 11: `false` blocks every production qualification claim that depends on the resource (a host-exported
    /// NVMe-oF development disk, §3.28). Never assumed: a record the registry creates on assignment starts `false`.
    pub qualification_eligible: bool,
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
    /// (`NVP_OWNERSHIP_CONFLICT`). Also: a transition the record's state does not allow (a transfer outside
    /// `Releasing`, a release with a delegation outstanding), and a delegate's release without DMA fencing (INV-NVP-45).
    Conflict,
    /// The record is `Disputed`: only an administrator's resolution moves it (`NVP_OWNERSHIP_DISPUTED`, §3.9).
    Disputed,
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
    /// The last [`Delegation::id`] drawn (0: none yet); a new grant takes the next one, so an id is never reused.
    last_delegation_id: u32,
}

impl Registry {
    /// A registry loaded with `records` (for example [`m0_baseline`]); a later duplicate replaces an earlier one. New
    /// delegation ids continue after the highest one loaded.
    pub fn with_records(records: impl IntoIterator<Item = ResourceOwnershipRecord>) -> Self {
        let mut r = Self::default();
        for rec in records {
            for d in &rec.delegations {
                r.last_delegation_id = r.last_delegation_id.max(d.id);
            }
            r.records.insert((rec.kind, rec.resource.clone()), rec);
            r.generation = r.generation.saturating_add(1);
        }
        r
    }

    /// Starts the generation at `floor` when it is below it; every later change still moves it by one.
    ///
    /// The registry lives in process memory until the `0x80A0` host-journal codec carries it (module docs), so a
    /// restarted agent would begin again at its baseline count while a role still holds a view from the previous run,
    /// and a role applies only a newer `registry_generation` (SEAM-26 §3.6). A floor above every earlier run's
    /// generation (the caller's choice: the agent seeds it from the realtime clock at start) keeps a new run's views
    /// newer than any the roles hold.
    #[must_use]
    pub fn with_generation_floor(mut self, floor: u64) -> Self {
        self.generation = self.generation.max(floor);
        self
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

    /// The resources among `depends_on` that block a production qualification claim (§3.5 row 11, CT-NVP-42): each
    /// one whose record says `qualification_eligible = false`, and each one with no record at all (fail closed: an
    /// unrecorded resource is never assumed eligible). Empty means nothing here blocks the claim.
    pub fn production_blockers<'a>(
        &self,
        depends_on: impl IntoIterator<Item = (PlatformResourceKind, &'a ResourceId)>,
    ) -> Vec<(PlatformResourceKind, ResourceId)> {
        depends_on
            .into_iter()
            .filter(|(kind, resource)| {
                !self
                    .get(*kind, resource)
                    .is_some_and(|r| r.qualification_eligible)
            })
            .map(|(kind, resource)| (kind, resource.clone()))
            .collect()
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
            Some(r) if r.state == OwnershipState::Disputed => return Err(NvpError::Disputed),
            // SEAM-26 INV-NVP-01: one owner per resource; a second assignment changes nothing (§3.9 row 1)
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
                        qualification_eligible: false,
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

    /// The owner `granted_by` delegates `rights` on `(kind, resource)` to `delegate`. A first grant takes a new
    /// [`Delegation::id`] at version 1; a re-grant to the same delegate keeps its id and moves its version by one.
    ///
    /// # Errors
    /// [`NvpError::NotDelegated`] with no assigned record; [`NvpError::Conflict`] when `granted_by` is not the owner
    /// (nv-stx never self-delegates) or delegates to itself, while `delegate`'s earlier delegation is `Revoking`, or when
    /// the id or version space is spent (never wrapped).
    pub fn delegate(
        &mut self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
        granted_by: OwnerId,
        delegate: OwnerId,
        rights: DelegatedRights,
    ) -> Result<(), NvpError> {
        let next_id = self.last_delegation_id.checked_add(1);
        let r = self
            .records
            .get_mut(&(kind, resource.clone()))
            .filter(|r| r.state == OwnershipState::Assigned)
            .ok_or(NvpError::NotDelegated)?;
        if r.owner != granted_by || delegate == granted_by || delegate == OwnerId::NONE {
            return Err(NvpError::Conflict);
        }
        // SEAM-26 INV-NVP-45: a Revoking delegation leaves only on its fenced release, never by being replaced
        if r.delegations
            .iter()
            .any(|d| d.delegate == delegate && !d.active)
        {
            return Err(NvpError::Conflict);
        }
        // §3.5: a delegation id is per record and never reused; its version moves on any change of rights
        let (id, version, fresh) = match r.delegations.iter().find(|d| d.delegate == delegate) {
            Some(d) => (
                d.id,
                d.version.checked_add(1).ok_or(NvpError::Conflict)?,
                false,
            ),
            None => (next_id.ok_or(NvpError::Conflict)?, 1, true),
        };
        r.delegations.retain(|d| d.delegate != delegate);
        r.delegations.push(Delegation {
            id,
            version,
            delegate,
            rights,
            active: true,
        });
        r.generation = r.generation.saturating_add(1);
        if fresh {
            self.last_delegation_id = id;
        }
        self.generation = self.generation.saturating_add(1);
        Ok(())
    }

    /// The record of `(kind, resource)` for a transition.
    fn record_mut(
        &mut self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
    ) -> Result<&mut ResourceOwnershipRecord, NvpError> {
        self.records
            .get_mut(&(kind, resource.clone()))
            .ok_or(NvpError::NotDelegated)
    }

    /// One successful transition: the record's generation and the registry's move together.
    fn bump(&mut self, kind: PlatformResourceKind, resource: &ResourceId) {
        if let Some(r) = self.records.get_mut(&(kind, resource.clone())) {
            r.generation = r.generation.saturating_add(1);
        }
        self.generation = self.generation.saturating_add(1);
    }

    /// The owner `granted_by` revokes its delegation to `delegate` on `(kind, resource)`: the delegation goes
    /// `Revoking`, so it no longer counts for the guard, and stays listed until the delegate reports its release
    /// ([`Self::release_delegation`]).
    ///
    /// # Errors
    /// [`NvpError::NotDelegated`] with no record or no active delegation to `delegate`; [`NvpError::Conflict`] when
    /// `granted_by` is not the record's owner.
    pub fn revoke(
        &mut self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
        granted_by: OwnerId,
        delegate: OwnerId,
    ) -> Result<(), NvpError> {
        let r = self.record_mut(kind, resource)?;
        // only the record's owner grants or revokes a delegation (SEAM-26 §3.7)
        if r.owner != granted_by || granted_by == OwnerId::NONE {
            return Err(NvpError::Conflict);
        }
        let d = r
            .delegations
            .iter_mut()
            .find(|d| d.active && d.delegate == delegate)
            .ok_or(NvpError::NotDelegated)?;
        d.active = false;
        self.bump(kind, resource);
        Ok(())
    }

    /// The delegate reports the release of its `Revoking` delegation (SEAM-26 `OwnershipRelease`): its use ended, its
    /// handles are closed and the physical DMA fence passed. The delegation becomes `Revoked` and leaves the record.
    ///
    /// # Errors
    /// [`NvpError::Conflict`] when `dma_fenced` is false; [`NvpError::NotDelegated`] with no record or no `Revoking`
    /// delegation to `delegate`.
    pub fn release_delegation(
        &mut self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
        delegate: OwnerId,
        dma_fenced: bool,
    ) -> Result<(), NvpError> {
        // SEAM-26 INV-NVP-45: a delegation is Revoked only on a release with dma_fenced; a stopped process is not one
        if !dma_fenced {
            return Err(NvpError::Conflict);
        }
        let r = self.record_mut(kind, resource)?;
        let i = r
            .delegations
            .iter()
            .position(|d| !d.active && d.delegate == delegate)
            .ok_or(NvpError::NotDelegated)?;
        r.delegations.remove(i);
        self.bump(kind, resource);
        Ok(())
    }

    /// An administrator of the owner `by` requests the release or transfer of `(kind, resource)`: `Assigned` →
    /// `Releasing`, and every active delegation goes `Revoking` with it, so each delegate drains and reports its fenced
    /// release ([`Self::release_delegation`]). Nothing new is granted while the record is `Releasing` (§3.5).
    ///
    /// # Errors
    /// [`NvpError::NotDelegated`] with no record; [`NvpError::Disputed`] for a disputed record;
    /// [`NvpError::Conflict`] when the record is not `Assigned` or `by` is not its owner.
    pub fn begin_release(
        &mut self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
        by: OwnerId,
    ) -> Result<(), NvpError> {
        let r = self.record_mut(kind, resource)?;
        if r.state == OwnershipState::Disputed {
            return Err(NvpError::Disputed);
        }
        if r.state != OwnershipState::Assigned || r.owner != by {
            return Err(NvpError::Conflict);
        }
        r.state = OwnershipState::Releasing;
        Self::leave_assigned(r);
        self.bump(kind, resource);
        Ok(())
    }

    /// A record leaving `Assigned` takes every active delegation to `Revoking` (§3.5 delegation diagram: "Active →
    /// Revoking: owner revokes, expiry, record leaves Assigned"), so none counts again without a new grant.
    fn leave_assigned(r: &mut ResourceOwnershipRecord) {
        for d in &mut r.delegations {
            d.active = false;
        }
    }

    /// The owner `by` confirms its release once every delegation is `Revoked`: `Releasing` → `Unassigned`, with no
    /// owner.
    ///
    /// # Errors
    /// [`NvpError::NotDelegated`] with no record; [`NvpError::Conflict`] when the record is not `Releasing`, `by` is
    /// not its owner, or a delegation is still listed.
    pub fn finish_release(
        &mut self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
        by: OwnerId,
    ) -> Result<(), NvpError> {
        let r = self.record_mut(kind, resource)?;
        if r.state != OwnershipState::Releasing || r.owner != by || !r.delegations.is_empty() {
            return Err(NvpError::Conflict);
        }
        r.state = OwnershipState::Unassigned;
        r.owner = OwnerId::NONE;
        self.bump(kind, resource);
        Ok(())
    }

    /// Transfers `(kind, resource)` from its `Releasing` owner to `to` in one generation step (§3.5 `Releasing` →
    /// `Assigned`), once every delegation is `Revoked`, on the stated `basis`.
    ///
    /// # Errors
    /// [`NvpError::NotDelegated`] with no record; [`NvpError::Disputed`] for a disputed record;
    /// [`NvpError::Conflict`] when the record is not `Releasing`, a delegation is still listed, or `to` is
    /// [`OwnerId::NONE`] or the old owner.
    pub fn transfer(
        &mut self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
        to: OwnerId,
        basis: TransferBasis,
    ) -> Result<(), NvpError> {
        // SEAM-26 INV-NVP-01: a transfer follows the old owner's confirmed release or its recorded fencing, and the
        // caller must say which; the record's state and its empty delegation set are what this function checks
        match basis {
            TransferBasis::ReleaseConfirmed | TransferBasis::OldOwnerFenced => {}
        }
        let r = self.record_mut(kind, resource)?;
        if r.state == OwnershipState::Disputed {
            return Err(NvpError::Disputed);
        }
        if r.state != OwnershipState::Releasing
            || !r.delegations.is_empty()
            || to == OwnerId::NONE
            || to == r.owner
        {
            return Err(NvpError::Conflict);
        }
        r.owner = to;
        r.state = OwnershipState::Assigned;
        self.bump(kind, resource);
        Ok(())
    }

    /// Marks an `Assigned` record `Disputed` (§3.9 rows 4 and 5: a foreign controller task, or a change no tracked
    /// owner explains). Its owner stays recorded, every active delegation goes `Revoking` (the record leaves
    /// `Assigned`), and the guard grants nothing on it until an administrator resolves it; a resolution revives no
    /// delegation, so the owner grants again after the delegates' fenced releases. Disputing a disputed record changes
    /// nothing.
    ///
    /// # Errors
    /// [`NvpError::NotDelegated`] with no record; [`NvpError::Conflict`] for any state but `Assigned` and `Disputed`.
    pub fn dispute(
        &mut self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
    ) -> Result<(), NvpError> {
        let r = self.record_mut(kind, resource)?;
        match r.state {
            OwnershipState::Disputed => return Ok(()),
            OwnershipState::Assigned => {
                r.state = OwnershipState::Disputed;
                Self::leave_assigned(r);
            }
            _ => return Err(NvpError::Conflict),
        }
        self.bump(kind, resource);
        Ok(())
    }

    /// An administrator resolves a dispute: names the owner and records the competitor removed or fenced (§3.9). The
    /// record goes `Assigned` to `owner`. Naming a different owner is a transfer, so every delegation must be released
    /// first.
    ///
    /// # Errors
    /// [`NvpError::NotDelegated`] with no record; [`NvpError::Conflict`] when the record is not `Disputed`, the
    /// competitor is not recorded fenced, `owner` is [`OwnerId::NONE`], or a new owner is named while a delegation is
    /// still listed.
    pub fn resolve_dispute(
        &mut self,
        kind: PlatformResourceKind,
        resource: &ResourceId,
        owner: OwnerId,
        competitor_fenced: bool,
    ) -> Result<(), NvpError> {
        let r = self.record_mut(kind, resource)?;
        // SEAM-26 INV-NVP-04: only an administrator clears Disputed, with the competitor removed or fenced
        if r.state != OwnershipState::Disputed
            || !competitor_fenced
            || owner == OwnerId::NONE
            || (owner != r.owner && !r.delegations.is_empty())
        {
            return Err(NvpError::Conflict);
        }
        r.owner = owner;
        r.state = OwnershipState::Assigned;
        self.bump(kind, resource);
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
                    id: 1,
                    version: 1,
                    delegate: OwnerId::NVSTX,
                    rights: DelegatedRights::Observe,
                    active: true,
                }],
                // §3.28: fsp01's clock has no time sync (LK `Unqualified`), and nothing on fsp01 is production
                // qualification evidence; it agrees with tests/benchmarks/m0/platform/fsp01-registry.v0.json (CT-NVP-42)
                qualification_eligible: false,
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

    /// S4.13 slice 5b (review HIGH): a registry started with a floor above an earlier run's generation reports a
    /// generation above it from the start and every change moves it on by one, so a role holding the earlier run's view
    /// takes the new run's views as newer; a floor below the loaded count changes nothing.
    #[test]
    fn a_generation_floor_keeps_a_new_runs_views_newer_than_an_earlier_runs() {
        let k = PlatformResourceKind::NetworkFunction;
        let fn0 = id("fn/0000:03:00.0");
        // the earlier run: baseline, then a change
        let mut earlier = Registry::with_records(m0_baseline());
        earlier.assign(k, &fn0, OwnerId::PLATFORM_OS).unwrap();
        let held = earlier.generation();
        // the new run, seeded above it
        let mut new_run = Registry::with_records(m0_baseline()).with_generation_floor(held + 1_000);
        assert!(new_run.generation() > held);
        let start = new_run.generation();
        new_run.assign(k, &fn0, OwnerId::PLATFORM_OS).unwrap();
        assert_eq!(new_run.generation(), start + 1);
        // a floor below the loaded count is ignored
        let base = Registry::with_records(m0_baseline());
        let count = base.generation();
        assert_eq!(base.with_generation_floor(0).generation(), count);
    }

    /// S4.13 slice 5 (§3.5): a first grant takes the next delegation id at version 1, continuing after the ids loaded;
    /// a re-grant to the same delegate keeps its id and moves its version; another record's grant takes a new id.
    #[test]
    fn delegation_ids_are_never_reused_and_versions_move_on_a_regrant() {
        let mut r = Registry::with_records(m0_baseline());
        let (fn0, fn1) = (id("fn/0000:03:00.0"), id("fn/0000:03:00.1"));
        let k = PlatformResourceKind::NetworkFunction;
        let of = |r: &Registry, res: &ResourceId| {
            r.get(k, res)
                .and_then(|x| x.delegations.first().copied())
                .map(|d| (d.id, d.version, d.rights))
        };
        r.assign(k, &fn0, OwnerId::PLATFORM_OS).unwrap();
        r.assign(k, &fn1, OwnerId::PLATFORM_OS).unwrap();
        r.delegate(
            k,
            &fn0,
            OwnerId::PLATFORM_OS,
            OwnerId::NVSTX,
            DelegatedRights::Observe,
        )
        .unwrap();
        // the baseline's clock delegation is id 1
        assert_eq!(of(&r, &fn0), Some((2, 1, DelegatedRights::Observe)));
        r.delegate(
            k,
            &fn0,
            OwnerId::PLATFORM_OS,
            OwnerId::NVSTX,
            DelegatedRights::Use,
        )
        .unwrap();
        assert_eq!(of(&r, &fn0), Some((2, 2, DelegatedRights::Use)));
        r.delegate(
            k,
            &fn1,
            OwnerId::PLATFORM_OS,
            OwnerId::NVSTX,
            DelegatedRights::Use,
        )
        .unwrap();
        assert_eq!(of(&r, &fn1), Some((3, 1, DelegatedRights::Use)));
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
        assert_eq!(
            PlatformResourceKind::NetworkFunction.name(),
            "network-function"
        );
        assert_eq!(PlatformResourceKind::SubFunction.name(), "sub-function");
        assert_eq!(
            PlatformResourceKind::QueueAllocation.name(),
            "queue-allocation"
        );
    }

    /// The codes are the SEAM-26 §3.2 registry's (the table's values, written out here; CP-015's claim tests hold them
    /// against `nv_stx_types::platform::PlatformResourceKind` as a second source).
    #[test]
    fn the_kind_codes_are_the_registry_codes() {
        use PlatformResourceKind as K;
        let got = [
            K::NetworkFunction,
            K::SubFunction,
            K::QueueAllocation,
            K::WritableDisk,
            K::StorageController,
            K::ClockServo,
        ]
        .map(K::code);
        assert_eq!(got, [0x0020, 0x0021, 0x0022, 0x0030, 0x0031, 0x0040]);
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
