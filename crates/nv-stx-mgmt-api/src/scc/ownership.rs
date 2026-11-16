//! The ownership view a role's local guard runs on (SEAM-17 §3.21.1 platform additions; SEAM-26 §3.6-§3.8; S4.13
//! slice 5): `OwnershipView` (tag 14), agent → role, on the role's session start and after every change of the node's
//! resource-ownership registry.
//!
//! - **What it holds.** `registry_generation` (the node registry's, never 0) and one [`OwnerRefEntry`] per record with a
//!   delegation to the role: the record's kind, resource, owner and generation, and the delegation's id, version, rights,
//!   quota and state (`Active` or `Revoking`; a `Revoked` delegation has left the record).
//! - **Codes.** `kind` is the SEAM-26 §3.2 registry code (`0x0020` network-function, ...). `rights` and `state` take
//!   the SEAM-03 protobuf mirror's numbers of the same §3.5 enums (`nv_stx_metadata::records::platform`): rights 1
//!   observe, 2 use, 3 allocate, 4 operate, 5 own; state 1 active, 2 revoking; 0 is never valid. `quota` is set exactly
//!   for `allocate`. `resource` is the registry's resource text (the §3.2 selector for the BlueField kinds), without a
//!   node prefix: the view never leaves the node.
//! - **Bounds.** At most [`MAX_VIEW_ENTRIES`] entries (the view fits one 64 KiB packet), each resource 1..=
//!   [`MAX_RESOURCE_BYTES`] printable ASCII bytes, owners 1..=0xFFFE (SEAM-26 §3.4), no `(kind, resource)` twice
//!   ([`check_ownership_view`]). A role applies only a view whose `registry_generation` is newer than the one it holds.
//! - **Who gets it.** Only a role whose `HelloAck` offered [`CAP_OWNERSHIP_VIEW_V1`] ([`may_push_ownership_view`]); the
//!   view carries no answer message: [`push_ownership_view`] is `Hello`, the checked `HelloAck`, the view, and close.

use core::fmt;

use nv_stx_config::instance_token::InstanceToken;

use super::{
    CheckedHelloAck, Hello, Role, ScBody, SccRefusal, SccTransport, check_hello_ack, encode_packet,
};

/// The capability a role offers in `HelloAck.capabilities` when it holds the agent's `OwnershipView`.
pub const CAP_OWNERSHIP_VIEW_V1: &str = "ownership-view.v1";
/// Most entries of one view.
pub const MAX_VIEW_ENTRIES: usize = 128;
/// Longest `OwnerRefEntry.resource`, in bytes (SEAM-26 §3.2: a selector is at most 200 bytes).
pub const MAX_RESOURCE_BYTES: usize = 200;
/// Largest owner ordinal (SEAM-26 §3.4: 0 and 0xFFFF are invalid).
pub const MAX_OWNER: u32 = 0xFFFE;

/// `OwnerRefEntry.rights`: observe.
pub const RIGHTS_OBSERVE: u32 = 1;
/// `OwnerRefEntry.rights`: use.
pub const RIGHTS_USE: u32 = 2;
/// `OwnerRefEntry.rights`: allocate (with `quota`).
pub const RIGHTS_ALLOCATE: u32 = 3;
/// `OwnerRefEntry.rights`: operate.
pub const RIGHTS_OPERATE: u32 = 4;
/// `OwnerRefEntry.rights`: own.
pub const RIGHTS_OWN: u32 = 5;
/// `OwnerRefEntry.state`: active.
pub const STATE_ACTIVE: u32 = 1;
/// `OwnerRefEntry.state`: revoking.
pub const STATE_REVOKING: u32 = 2;

/// Agent → role: the records with a delegation to the role (`nvstx.mgmt.scc.v1.OwnershipView`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OwnershipView {
    /// The node registry's generation (not 0).
    #[prost(uint64, tag = "1")]
    pub registry_generation: u64,
    /// One entry per record with a delegation to the role.
    #[prost(message, repeated, tag = "2")]
    pub entries: Vec<OwnerRefEntry>,
}

/// One record with a delegation to the role (`nvstx.mgmt.scc.v1.OwnerRefEntry`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OwnerRefEntry {
    /// The SEAM-26 §3.2 kind code.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// The registry's resource text (ASCII).
    #[prost(bytes = "vec", tag = "2")]
    pub resource: Vec<u8>,
    /// The record's owner ordinal.
    #[prost(uint32, tag = "3")]
    pub owner: u32,
    /// The record's generation.
    #[prost(uint64, tag = "4")]
    pub generation: u64,
    /// The delegation's id.
    #[prost(uint32, tag = "5")]
    pub delegation_id: u32,
    /// The delegation's version.
    #[prost(uint32, tag = "6")]
    pub delegation_version: u32,
    /// [`RIGHTS_OBSERVE`] ..= [`RIGHTS_OWN`].
    #[prost(uint32, tag = "7")]
    pub rights: u32,
    /// The allocation bound: set exactly for [`RIGHTS_ALLOCATE`].
    #[prost(uint32, tag = "8")]
    pub quota: u32,
    /// [`STATE_ACTIVE`] or [`STATE_REVOKING`].
    #[prost(uint32, tag = "9")]
    pub state: u32,
}

/// Why an `OwnershipView` breaks its bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewRefusal {
    /// `registry_generation` is 0.
    GenerationZero,
    /// More than [`MAX_VIEW_ENTRIES`] entries.
    TooManyEntries,
    /// Entry `index` breaks a field rule (module docs "Codes", "Bounds").
    Entry {
        /// The entry's index.
        index: usize,
        /// The field.
        field: &'static str,
    },
    /// Entry `index` repeats an earlier `(kind, resource)`.
    Duplicate {
        /// The entry's index.
        index: usize,
    },
}

impl fmt::Display for ViewRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenerationZero => f.write_str("OwnershipView registry_generation is 0"),
            Self::TooManyEntries => {
                write!(f, "OwnershipView has more than {MAX_VIEW_ENTRIES} entries")
            }
            Self::Entry { index, field } => {
                write!(f, "OwnershipView entry {index}: {field} is malformed")
            }
            Self::Duplicate { index } => {
                write!(f, "OwnershipView entry {index} repeats a (kind, resource)")
            }
        }
    }
}

impl std::error::Error for ViewRefusal {}

/// The first field rule `e` breaks, if any.
fn entry_field(e: &OwnerRefEntry) -> Option<&'static str> {
    if e.kind == 0 || e.kind > u32::from(u16::MAX) {
        return Some("kind");
    }
    if e.resource.is_empty()
        || e.resource.len() > MAX_RESOURCE_BYTES
        || !e.resource.iter().all(u8::is_ascii_graphic)
    {
        return Some("resource");
    }
    if e.owner == 0 || e.owner > MAX_OWNER {
        return Some("owner");
    }
    if e.generation == 0 {
        return Some("generation");
    }
    if e.delegation_id == 0 {
        return Some("delegation_id");
    }
    if e.delegation_version == 0 {
        return Some("delegation_version");
    }
    if !(RIGHTS_OBSERVE..=RIGHTS_OWN).contains(&e.rights) {
        return Some("rights");
    }
    if (e.rights == RIGHTS_ALLOCATE) != (e.quota != 0) {
        return Some("quota");
    }
    if e.state != STATE_ACTIVE && e.state != STATE_REVOKING {
        return Some("state");
    }
    None
}

/// The bounds of one `OwnershipView` (module docs "Bounds").
///
/// # Errors
/// [`ViewRefusal`]: the first rule broken.
pub fn check_ownership_view(v: &OwnershipView) -> Result<(), ViewRefusal> {
    if v.registry_generation == 0 {
        return Err(ViewRefusal::GenerationZero);
    }
    if v.entries.len() > MAX_VIEW_ENTRIES {
        return Err(ViewRefusal::TooManyEntries);
    }
    let mut seen = std::collections::BTreeSet::new();
    for (index, e) in v.entries.iter().enumerate() {
        if let Some(field) = entry_field(e) {
            return Err(ViewRefusal::Entry { index, field });
        }
        if !seen.insert((e.kind, e.resource.as_slice())) {
            return Err(ViewRefusal::Duplicate { index });
        }
    }
    Ok(())
}

/// Whether the agent may push an `OwnershipView` to the role behind `ack`: only a storage role (CP-015's host; lb and
/// kms are later slices) that offered [`CAP_OWNERSHIP_VIEW_V1`] in this session's `HelloAck`.
#[must_use]
pub fn may_push_ownership_view(ack: &CheckedHelloAck) -> bool {
    ack.role == Role::Storage && ack.ownership_view_v1
}

/// Why [`push_ownership_view`] pushed nothing. Carries no token byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushError {
    /// The view breaks its bounds; nothing was sent.
    Malformed(ViewRefusal),
    /// The view does not fit one SCC packet; nothing was sent.
    Oversize,
    /// The role's `HelloAck` failed [`check_hello_ack`]; no view was sent.
    Refused(SccRefusal),
    /// The checked role does not take the view ([`may_push_ownership_view`]); no view was sent.
    NotOffered,
    /// The socket failed or timed out, the role closed, or it answered the `Hello` with another message.
    Unavailable,
}

impl fmt::Display for PushError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(r) => write!(f, "the ownership view is malformed: {r}"),
            Self::Oversize => f.write_str("the ownership view does not fit one SCC packet"),
            Self::Refused(r) => write!(f, "the role's HelloAck was refused: {r}"),
            Self::NotOffered => f.write_str("the role did not offer ownership-view.v1"),
            Self::Unavailable => f.write_str("the SCC session failed before the view was sent"),
        }
    }
}

impl std::error::Error for PushError {}

/// The agent's push of `view` over a fresh SCC session `t`: the view's bounds and packet first, then `Hello`, the
/// role's `HelloAck` checked against `token` (the current launch's) as [`Role::Storage`], [`may_push_ownership_view`],
/// and exactly one `OwnershipView`. The role sends no answer; the caller closes the session.
///
/// # Errors
/// [`PushError`]; every error but a failed view send means no view was sent.
pub fn push_ownership_view<T: SccTransport + ?Sized>(
    t: &mut T,
    token: &InstanceToken,
    view: &OwnershipView,
) -> Result<(), PushError> {
    check_ownership_view(view).map_err(PushError::Malformed)?;
    let packet =
        encode_packet(ScBody::OwnershipView(view.clone())).map_err(|_| PushError::Oversize)?;
    let hello =
        encode_packet(ScBody::Hello(Hello::current())).map_err(|_| PushError::Unavailable)?;
    t.send(&hello).map_err(|_| PushError::Unavailable)?;
    let ack = match super::next(t).map_err(|_| PushError::Unavailable)? {
        ScBody::HelloAck(ack) => ack,
        _ => return Err(PushError::Unavailable),
    };
    let checked = check_hello_ack(token, Role::Storage, &ack).map_err(PushError::Refused)?;
    // SEAM-26 INV-NVP-02: the view goes only to the launched storage role that holds it for its local guard
    if !may_push_ownership_view(&checked) {
        return Err(PushError::NotOffered);
    }
    t.send(&packet).map_err(|_| PushError::Unavailable)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn entry() -> OwnerRefEntry {
        OwnerRefEntry {
            kind: 0x0020,
            resource: b"fn/0000:03:00.0".to_vec(),
            owner: 3,
            generation: 2,
            delegation_id: 2,
            delegation_version: 1,
            rights: RIGHTS_USE,
            quota: 0,
            state: STATE_ACTIVE,
        }
    }

    /// Each field rule refuses its entry (deny), and the well-formed view passes (allow).
    #[test]
    fn the_view_bounds_refuse_each_broken_field() {
        let ok = OwnershipView {
            registry_generation: 4,
            entries: vec![entry()],
        };
        assert_eq!(check_ownership_view(&ok), Ok(()));
        type Break = (&'static str, fn(&mut OwnerRefEntry));
        let broken: [Break; 11] = [
            ("kind", |e| e.kind = 0),
            ("kind", |e| e.kind = 0x1_0000),
            ("resource", |e| e.resource.clear()),
            ("resource", |e| e.resource = b"fn/a b".to_vec()),
            ("owner", |e| e.owner = 0xFFFF),
            ("generation", |e| e.generation = 0),
            ("delegation_id", |e| e.delegation_id = 0),
            ("delegation_version", |e| e.delegation_version = 0),
            ("rights", |e| e.rights = 6),
            ("quota", |e| e.quota = 4),
            ("state", |e| e.state = 3),
        ];
        for (field, f) in broken {
            let mut v = ok.clone();
            f(&mut v.entries[0]);
            assert_eq!(
                check_ownership_view(&v),
                Err(ViewRefusal::Entry { index: 0, field }),
                "{field}"
            );
        }
        let mut alloc = ok.clone();
        alloc.entries[0].rights = RIGHTS_ALLOCATE;
        assert_eq!(
            check_ownership_view(&alloc),
            Err(ViewRefusal::Entry {
                index: 0,
                field: "quota"
            })
        );
        alloc.entries[0].quota = 8;
        assert_eq!(check_ownership_view(&alloc), Ok(()));
        let mut twice = ok.clone();
        twice.entries.push(entry());
        assert_eq!(
            check_ownership_view(&twice),
            Err(ViewRefusal::Duplicate { index: 1 })
        );
        let zero = OwnershipView {
            registry_generation: 0,
            entries: vec![],
        };
        assert_eq!(
            check_ownership_view(&zero),
            Err(ViewRefusal::GenerationZero)
        );
        let mut many = OwnershipView {
            registry_generation: 1,
            entries: Vec::new(),
        };
        for i in 0..=MAX_VIEW_ENTRIES {
            let mut e = entry();
            e.resource = format!("fn/0000:03:{i:02x}.0").into_bytes();
            many.entries.push(e);
        }
        assert_eq!(
            check_ownership_view(&many),
            Err(ViewRefusal::TooManyEntries)
        );
        many.entries.pop();
        assert_eq!(check_ownership_view(&many), Ok(()));
        // the largest view still fits one packet
        assert!(encode_packet(ScBody::OwnershipView(many)).is_ok());
    }
}
