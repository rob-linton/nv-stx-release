//! The namespace endpoint lifecycle (SEAM-12 §3.8.2-§3.8.4): alias names, endpoint states and their transitions, the
//! generation bump table, tombstones and alias bindings, and the publication preconditions. Pure: no I/O. The record
//! bytes are SEAM-03's (§3.8.5); this module is the logical content the management host and CP-023 enforce.
//!
//! - [`AliasName`] validates §3.8.2's syntax: lowercase A-labels, at most 253 bytes, labels of 1..=63 `[a-z0-9-]`
//!   bytes not starting or ending with `-`, no trailing dot, not an IP literal. A lookup is by the whole string; labels
//!   are never parsed into tenant or namespace names.
//! - [`EndpointState::on`] is §3.8.4's state diagram; anything else is refused. `Retired` is final.
//! - [`bump`] is §3.8.3's table: which change moves `generation`, which moves `exposure_revision`, and which tombstones
//!   the generation it leaves.
//! - [`AliasBindings`] holds one non-retired endpoint per alias cluster-wide, tombstones forever (no removal API,
//!   INV-NET-16) and never rebinds a retired alias to another namespace until it is explicitly released (OD-NET-11).
//! - [`check_publication`] lists every §3.8.4 precondition that fails; the SAN coverage one (INV-NET-15) is computed
//!   here with RFC 6125 single-left-label wildcard matching.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_errors::{ErrorCode, net};
use nv_stx_types::generation::EndpointGeneration;
use nv_stx_types::id::{EndpointId, NamespaceId};

/// §3.8.1: at most this many aliases per endpoint.
pub const MAX_ALIASES: usize = 16;
/// §3.8.2: an alias is at most this many bytes.
pub const MAX_ALIAS_BYTES: usize = 253;
/// §3.8.2: a label is at most this many bytes.
pub const MAX_LABEL_BYTES: usize = 63;

/// A validated alias (§3.8.2): lowercase ASCII A-labels.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AliasName(String);

/// Why a string is not an alias (§3.8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasError {
    /// Empty, or longer than [`MAX_ALIAS_BYTES`].
    Length,
    /// A trailing dot (an absolute name).
    TrailingDot,
    /// A label is empty, longer than [`MAX_LABEL_BYTES`], has a byte outside `[a-z0-9-]` (uppercase included: aliases
    /// are stored lowercase) or starts or ends with `-`.
    Label,
    /// An IPv4 or IPv6 literal.
    IpLiteral,
}

impl AliasName {
    /// Validates `s` as an alias.
    ///
    /// # Errors
    /// The first [`AliasError`] rule `s` breaks.
    pub fn new(s: &str) -> Result<AliasName, AliasError> {
        if s.is_empty() || s.len() > MAX_ALIAS_BYTES {
            return Err(AliasError::Length);
        }
        if s.ends_with('.') {
            return Err(AliasError::TrailingDot);
        }
        if s.parse::<core::net::IpAddr>().is_ok() {
            return Err(AliasError::IpLiteral);
        }
        let label_ok = |l: &str| {
            (1..=MAX_LABEL_BYTES).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        };
        if !s.split('.').all(label_ok) {
            return Err(AliasError::Label);
        }
        Ok(AliasName(s.to_owned()))
    }

    /// The alias.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// §3.8.1 `AliasEntry.styles`: bit 0 path-style, bit 1 virtual-hosted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressingStyles(pub u8);

impl AddressingStyles {
    /// Path-style addressing.
    pub const PATH: AddressingStyles = AddressingStyles(1);
    /// Virtual-hosted addressing (the certificate must also cover `*.{alias}`).
    pub const VIRTUAL: AddressingStyles = AddressingStyles(2);

    /// Whether every bit of `other` is set.
    #[must_use]
    pub fn contains(self, other: AddressingStyles) -> bool {
        self.0 & other.0 == other.0
    }
}

/// §3.8.1 `EndpointState` (codes as carried to SEAM-07).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EndpointState {
    /// Created, not yet published.
    Pending = 1,
    /// Published.
    Active = 2,
    /// Access denied and capabilities fenced.
    Suspended = 3,
    /// Final; its generations are tombstoned forever.
    Retired = 4,
}

/// A §3.8.4 lifecycle event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleEvent {
    /// `Pending → Active`, after [`check_publication`] passes.
    Publish,
    /// `Active → Suspended` (namespace or endpoint suspended).
    Suspend,
    /// `Suspended → Active`, preconditions re-checked.
    Reactivate,
    /// To `Retired` (delete, or the namespace deleting).
    Retire,
}

/// A transition §3.8.4's diagram does not have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransitionRefused {
    /// The state the endpoint is in.
    pub from: EndpointState,
    /// The event refused.
    pub event: LifecycleEvent,
}

impl EndpointState {
    /// The code carried to SEAM-07 `EndpointAliasBinding.state`.
    #[must_use]
    pub fn code(self) -> u8 {
        self as u8
    }

    /// The state after `event` (§3.8.4).
    ///
    /// # Errors
    /// [`TransitionRefused`] for any pair the diagram does not have; nothing leaves `Retired`.
    pub fn on(self, event: LifecycleEvent) -> Result<EndpointState, TransitionRefused> {
        use EndpointState::{Active, Pending, Retired, Suspended};
        use LifecycleEvent::{Publish, Reactivate, Retire, Suspend};
        match (self, event) {
            (Pending, Publish) | (Suspended, Reactivate) => Ok(Active),
            (Active, Suspend) => Ok(Suspended),
            (Pending | Active | Suspended, Retire) => Ok(Retired),
            _ => Err(TransitionRefused { from: self, event }),
        }
    }
}

/// A change to an endpoint record (§3.8.3's rows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// An alias added, removed or renamed.
    Aliases,
    /// Addressing styles changed.
    Styles,
    /// The certificate replaced (rotation).
    Certificate,
    /// A VIP, member or frontend set changed.
    Exposure,
    /// `Active ⇄ Suspended`.
    Suspension,
    /// Retirement.
    Retire,
}

/// What a [`Change`] moves (§3.8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bump {
    /// `generation` + 1.
    pub generation: bool,
    /// `exposure_revision` + 1.
    pub exposure_revision: bool,
    /// The generation in force before the change is tombstoned (on retirement: the final one).
    pub tombstone: bool,
}

/// §3.8.3's bump table.
#[must_use]
pub fn bump(c: Change) -> Bump {
    let b = |generation, exposure_revision, tombstone| Bump {
        generation,
        exposure_revision,
        tombstone,
    };
    match c {
        // an alias change never recycles the generation it leaves: it is tombstoned (§3.8.3, ADMIN §9.2 L282)
        Change::Aliases => b(true, false, true),
        Change::Styles | Change::Certificate => b(true, false, false),
        Change::Exposure => b(false, true, false),
        Change::Suspension => b(false, false, false),
        Change::Retire => b(false, false, true),
    }
}

/// Why an alias binding is refused (SEAM-12 §6 `NET_ENDPOINT_ALIAS_CONFLICT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasConflict {
    /// Bound to another non-retired endpoint (§3.8.2: at most one cluster-wide).
    Bound,
    /// Retired from another namespace and not released (OD-NET-11 quarantine).
    Quarantined,
    /// [`AliasBindings::release`] of an alias a non-retired endpoint still holds.
    NotRetired,
}

impl AliasConflict {
    /// The registered code.
    #[must_use]
    pub fn code(self) -> ErrorCode {
        net::NET_ENDPOINT_ALIAS_CONFLICT
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    endpoint: EndpointId,
    namespace: NamespaceId,
    retired: bool,
}

/// The cluster-wide alias bindings and the endpoint tombstones (§3.8.2, §3.8.4; SEAM-03 families `0x04`/`0x05`
/// hold the bytes). Tombstones have no removal path.
#[derive(Clone, Debug, Default)]
pub struct AliasBindings {
    aliases: BTreeMap<AliasName, Binding>,
    released: BTreeSet<AliasName>,
    tombstones: BTreeSet<(EndpointId, EndpointGeneration)>,
}

impl AliasBindings {
    /// An empty set.
    #[must_use]
    pub fn new() -> AliasBindings {
        AliasBindings::default()
    }

    /// Binds `alias` to `endpoint` of `namespace`. Rebinding the same endpoint is a no-op.
    ///
    /// # Errors
    /// [`AliasConflict::Bound`] when another non-retired endpoint holds it; [`AliasConflict::Quarantined`] when it was
    /// retired from another namespace and has not been released.
    pub fn bind(
        &mut self,
        alias: &AliasName,
        endpoint: EndpointId,
        namespace: NamespaceId,
    ) -> Result<(), AliasConflict> {
        if let Some(b) = self.aliases.get(alias) {
            if !b.retired {
                return if b.endpoint == endpoint {
                    Ok(())
                } else {
                    Err(AliasConflict::Bound)
                };
            }
            // SEAM-12 OD-NET-11: a retired alias goes to another namespace only after an explicit release
            if b.namespace != namespace && !self.released.contains(alias) {
                return Err(AliasConflict::Quarantined);
            }
        }
        self.released.remove(alias);
        self.aliases.insert(
            alias.clone(),
            Binding {
                endpoint,
                namespace,
                retired: false,
            },
        );
        Ok(())
    }

    /// The endpoint holding `alias`, while it is not retired.
    #[must_use]
    pub fn resolve(&self, alias: &AliasName) -> Option<EndpointId> {
        self.aliases
            .get(alias)
            .filter(|b| !b.retired)
            .map(|b| b.endpoint)
    }

    /// Tombstones `generation` of `endpoint` (a [`Bump`] with `tombstone`); permanent.
    pub fn tombstone(&mut self, endpoint: EndpointId, generation: EndpointGeneration) {
        self.tombstones.insert((endpoint, generation));
    }

    /// Whether `generation` of `endpoint` is tombstoned.
    #[must_use]
    pub fn is_tombstoned(&self, endpoint: EndpointId, generation: EndpointGeneration) -> bool {
        self.tombstones.contains(&(endpoint, generation))
    }

    /// Retires `endpoint` at its `final_generation`: the generation is tombstoned and each of its aliases stays
    /// recorded against its namespace (quarantined for any other namespace until released).
    pub fn retire(&mut self, endpoint: EndpointId, final_generation: EndpointGeneration) {
        self.tombstone(endpoint, final_generation);
        for b in self.aliases.values_mut().filter(|b| b.endpoint == endpoint) {
            b.retired = true;
        }
    }

    /// A super administrator's explicit release of a retired alias (audited by the caller, OD-NET-11): another
    /// namespace may then bind it. Tombstones are not touched.
    ///
    /// # Errors
    /// [`AliasConflict::NotRetired`] when a non-retired endpoint holds the alias.
    pub fn release(&mut self, alias: &AliasName) -> Result<(), AliasConflict> {
        match self.aliases.get(alias) {
            Some(b) if !b.retired => Err(AliasConflict::NotRetired),
            _ => {
                self.released.insert(alias.clone());
                Ok(())
            }
        }
    }
}

/// A §3.8.4 publication precondition, numbered as the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Precondition {
    /// 1: logical namespace, policy, credentials and scoped service assignments exist.
    LogicalSetup = 1,
    /// 2: every alias, and `*.{alias}` for a virtual-hosted alias, is covered by the certificate's SAN set.
    CertificateCoverage = 2,
    /// 3: every serving member implements the security profile; no confidential endpoint on a baseline terminator.
    SecurityProfile = 3,
    /// 4: production needs at least 2 independent ready members; single-node development accepts 1.
    IngressMembers = 4,
    /// 5: a confidential namespace's dependencies pass.
    ConfidentialDependencies = 5,
    /// 6: the endpoint is not published from an unapproved rack.
    ApprovedRack = 6,
}

impl Precondition {
    /// The registered code when one exists: coverage is `NET_ENDPOINT_CERT_COVERAGE` (SEAM-12 §6); the others are
    /// the management host's (SEAM-17) refusals.
    #[must_use]
    pub fn code(self) -> Option<ErrorCode> {
        (self == Precondition::CertificateCoverage).then_some(net::NET_ENDPOINT_CERT_COVERAGE)
    }
}

/// What §3.8.4's preconditions are judged on. The facts the management host gathers are passed in; SAN coverage is
/// computed from the aliases and the certificate's DNS SANs.
#[derive(Clone, Debug)]
pub struct PublicationFacts<'a> {
    /// Precondition 1.
    pub logical_setup_complete: bool,
    /// The endpoint's aliases and their styles (precondition 2).
    pub aliases: &'a [(AliasName, AddressingStyles)],
    /// The endpoint certificate's DNS SANs (precondition 2).
    pub certificate_sans: &'a [&'a str],
    /// Precondition 3.
    pub profile_implemented_by_every_member: bool,
    /// Independent ready members (precondition 4).
    pub ready_independent_members: usize,
    /// Single-node development, with the limitation displayed (precondition 4).
    pub single_node_development: bool,
    /// Precondition 5 (true for a baseline namespace).
    pub confidential_dependencies_pass: bool,
    /// Precondition 6.
    pub rack_approved: bool,
}

/// Whether a SAN covers `name` (RFC 6125: exact, ASCII case-insensitive, or a `*` that is the whole left-most label
/// and stands for exactly one label of `name`). A SAN that is itself a wildcard covers `*.{alias}` only when equal.
#[must_use]
pub fn san_covers(san: &str, name: &str) -> bool {
    if san.eq_ignore_ascii_case(name) {
        return true;
    }
    let Some(rest) = san.strip_prefix("*.") else {
        return false;
    };
    if rest.contains('*') || name.starts_with('*') {
        return false;
    }
    match name.split_once('.') {
        Some((label, tail)) => !label.is_empty() && tail.eq_ignore_ascii_case(rest),
        None => false,
    }
}

/// Every §3.8.4 precondition that fails, in table order; `Ok` when all hold.
///
/// # Errors
/// The failing preconditions.
pub fn check_publication(f: &PublicationFacts<'_>) -> Result<(), Vec<Precondition>> {
    let covered = |n: &str| f.certificate_sans.iter().any(|s| san_covers(s, n));
    // SEAM-12 INV-NET-15: every alias, and `*.{alias}` for a virtual-hosted one, is covered before publication
    let coverage = !f.aliases.is_empty()
        && f.aliases.iter().all(|(a, st)| {
            covered(a.as_str())
                && (!st.contains(AddressingStyles::VIRTUAL)
                    || covered(&format!("*.{}", a.as_str())))
        });
    let members = f.ready_independent_members >= 2
        || (f.single_node_development && f.ready_independent_members == 1);
    let failed: Vec<Precondition> = [
        (f.logical_setup_complete, Precondition::LogicalSetup),
        (coverage, Precondition::CertificateCoverage),
        (
            f.profile_implemented_by_every_member,
            Precondition::SecurityProfile,
        ),
        (members, Precondition::IngressMembers),
        (
            f.confidential_dependencies_pass,
            Precondition::ConfidentialDependencies,
        ),
        (f.rack_approved, Precondition::ApprovedRack),
    ]
    .into_iter()
    .filter_map(|(ok, p)| (!ok).then_some(p))
    .collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed)
    }
}
