//! The Windows layer of a GetObject or HeadObject (SEAM-14 §3.10 L3, §3.14; WP-D3-07 S4.7, XO ruling and SEAM-03
//! owner agreement of 13 November 2026), composed with the product decision (L2) by [`compose`]. Pure: nv-stx-lb reads
//! the inputs through SEAM-03 `ReadPolicyState` (the nearest explicit ancestor folder's canonical descriptor, the
//! caller's own IdentityMapping row and its SID row, and whether the caller owns the object, at one snapshot) and
//! passes trusted time.
//!
//! The layer applies iff some candidate folder of the key is Present; nv-stx-lb answers
//! [`WindowsLayer::NotApplicable`] itself otherwise. When it applies, every step fails closed (a refusal denies):
//! 1. the nearest folder's canonical bytes parse ([`SecurityDescriptor::from_self_relative`]);
//! 2. the object's effective descriptor is inherited from that folder at its depth (S4.7 task 3, "owner-at-GET", the
//!    SEAM-14 owner's ruling "compare principals, not SIDs"), by the [`ObjectOwner`] SEAM-03 answers (whether the
//!    version's `owner_principal` is the caller's principal):
//!    - [`ObjectOwner::Caller`]: `CREATOR OWNER` inherits as the caller's own user SID (the token of step 3, valid at
//!      both ends of the window), which is also the descriptor's owner;
//!    - [`ObjectOwner::Other`]: every `CREATOR OWNER` ACE, allow or deny, is left out (it names someone who is not
//!      this caller), and the descriptor has no owner, so `OWNER RIGHTS` matches nobody and grants no implicit
//!      owner rights;
//!    - [`ObjectOwner::Unknown`]: [`object_descriptor`](crate::inherit::object_descriptor)`(folder, depth, None,
//!      None)`: an inherited `CREATOR OWNER`
//!      allow is dropped, and a deny naming it (or `OWNER RIGHTS`) is an [`InheritFault`].
//!
//!    The group stays unknown (groups are not held), so a `CREATOR GROUP` deny is an [`InheritFault`] in every case;
//! 3. the caller's token is [`sid_token`]`(mapping, &[], t)` at both ends of the trusted-time interval, so the
//!    mapping is valid throughout it; no mapping, or any refusal at either end, denies;
//! 4. the group rule (mandatory while groups are not held): the token carries no group SIDs, so a deny ACE naming a
//!    group the caller belongs to would never match. An account SID (`S-1-5-21-…`) cannot be told apart from a
//!    group SID by its bytes, so any effective deny ACE naming an account SID other than the token's user denies;
//! 5. [`access_check`] for `FILE_READ_DATA` (GET and HEAD both read the object's data or its existence);
//! 6. [`compose`]: a product deny stands first; a Windows deny stands whatever the product allows (INV-AUZ-23).
use nv_stx_auth::AuthError;
use nv_stx_auth::decision::DecisionEffect;
use nv_stx_auth::windows::{DescriptorError, SecurityDescriptor, ace_type, rights};

use crate::access::{SidToken, access_check};
use crate::compose::{Composed, WindowsLayer, compose};
use crate::inherit::{InheritFault, OwnerSid, descriptor_for};
use crate::sid_token::{MappedSid, SidTokenRefused, is_account_sid, sid_token};

/// The right a GetObject or HeadObject requests of the Windows layer.
pub const GET_RIGHTS: u32 = rights::FILE_READ_DATA;

/// (S4.7 task 3) Who owns the object read, relative to the caller: SEAM-03 `ReadPolicyState`'s `caller_is_owner`
/// (the version's `owner_principal` compared with the caller's principal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectOwner {
    /// The caller put the version read.
    Caller,
    /// Another principal did.
    Other,
    /// The owner is not known (absent in the answer): never treated as either of the others.
    Unknown,
}

impl From<Option<bool>> for ObjectOwner {
    fn from(caller_is_owner: Option<bool>) -> Self {
        match caller_is_owner {
            Some(true) => Self::Caller,
            Some(false) => Self::Other,
            None => Self::Unknown,
        }
    }
}

/// The nearest explicit ancestor folder of the object, as `ReadPolicyState` answered it.
#[derive(Debug, Clone, Copy)]
pub struct NearestFolder<'a> {
    /// The folder's canonical self-relative descriptor (SecurityDescriptor `0x41`, at the folder's generation).
    pub canonical: &'a [u8],
    /// The implicit folders between it and the object: the count of `/` in the key after the folder's prefix.
    pub depth: u32,
}

/// Trusted time as an interval (SEAM-06 `TrustedClock`): the true time lies in `lower_ms..=upper_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedWindow {
    /// The earliest the true time may be.
    pub lower_ms: u64,
    /// The latest the true time may be.
    pub upper_ms: u64,
}

/// Why the Windows layer could not be evaluated: nv-stx-lb denies, exactly as the layer's own deny renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsRefused {
    /// The folder's canonical bytes do not parse.
    Descriptor(DescriptorError),
    /// The object's effective descriptor cannot be computed.
    Inherit(InheritFault),
    /// The caller's mapping builds no token at some instant of the trusted-time window.
    Token(SidTokenRefused),
    /// The trusted-time window is inverted.
    Clock,
    /// An effective deny ACE names an account SID other than the caller's: it may be a group the caller is in.
    ForeignAccountDeny,
    /// The access check refused its input.
    Check(AuthError),
}

/// The caller's token, valid at both ends of `t` (the mapping's validity is an interval, so valid throughout).
fn token(caller: Option<&MappedSid<'_>>, t: TrustedWindow) -> Result<SidToken, WindowsRefused> {
    if t.lower_ms > t.upper_ms {
        return Err(WindowsRefused::Clock);
    }
    // SEAM-14 INV-AUZ-26: groups are not held in this slice; the group rule below keeps that fail-closed
    let early = sid_token(caller, &[], t.lower_ms).map_err(WindowsRefused::Token)?;
    let late = sid_token(caller, &[], t.upper_ms).map_err(WindowsRefused::Token)?;
    if early != late {
        // the same row confers the same SID at every instant; anything else is not a token to trust
        return Err(WindowsRefused::Token(SidTokenRefused::NotAccountSid));
    }
    Ok(early)
}

/// The Windows layer for a GetObject or HeadObject of an object under `folder`, for the caller whose own mapping is
/// `caller`, of the object whose owner is `owner` relative to that caller (S4.7 task 3), at trusted time `t`.
///
/// # Errors
///
/// [`WindowsRefused`]: the caller must deny.
pub fn windows_layer(
    folder: NearestFolder<'_>,
    caller: Option<&MappedSid<'_>>,
    owner: ObjectOwner,
    t: TrustedWindow,
) -> Result<WindowsLayer, WindowsRefused> {
    // SEAM-14 INV-AUZ-25: the stored bytes parse losslessly or the layer refuses
    let sd = SecurityDescriptor::from_self_relative(folder.canonical)
        .map_err(WindowsRefused::Descriptor)?;
    // the token is built first, so an owner who is the caller resolves to its user SID; a refusal is raised after the
    // descriptor, in the layer's order
    let token = token(caller, t);
    // SEAM-14 INV-AUZ-24: (S4.7 task 3) CREATOR OWNER resolves only to the caller's own SID, valid throughout the
    // window, and only when the caller owns the object; another owner's CREATOR OWNER ACEs are left out; an unknown
    // owner drops the allow and refuses the deny (inherit.rs); CREATOR GROUP stays unresolved
    let owner_sid = match (owner, &token) {
        (ObjectOwner::Caller, Ok(caller_token)) => OwnerSid::Known(&caller_token.user),
        (ObjectOwner::Other, _) => OwnerSid::Other,
        // a caller with no token is refused below whatever the descriptor says
        (ObjectOwner::Caller, Err(_)) | (ObjectOwner::Unknown, _) => OwnerSid::Unknown,
    };
    let effective =
        descriptor_for(&sd, folder.depth, owner_sid, None).map_err(WindowsRefused::Inherit)?;
    let token = token?;
    // SEAM-14 INV-AUZ-24: (fail closed) a deny ACE that may name one of the caller's groups denies
    if let Some(dacl) = effective.dacl() {
        let foreign = dacl.aces().iter().any(|ace| {
            ace.ace_type() == ace_type::ACCESS_DENIED
                && is_account_sid(ace.sid())
                && *ace.sid() != token.user
        });
        if foreign {
            return Err(WindowsRefused::ForeignAccountDeny);
        }
    }
    access_check(&effective, &token, GET_RIGHTS)
        .map(WindowsLayer::Checked)
        .map_err(WindowsRefused::Check)
}

/// The composed L2 ∧ L3 answer of a GetObject or HeadObject. `folder` is `None` when no candidate folder of the key is
/// Present (the layer does not apply); `owner` is the object's owner relative to the caller (S4.7 task 3). A refused
/// layer is [`Composed::WindowsDenied`] with every requested bit ungranted, so it renders exactly like the layer's own
/// deny; the refusal's reason is returned beside it for the caller's log (this function logs nothing).
#[must_use]
pub fn windows_get(
    product: DecisionEffect,
    folder: Option<NearestFolder<'_>>,
    caller: Option<&MappedSid<'_>>,
    owner: ObjectOwner,
    t: TrustedWindow,
) -> (Composed, Option<WindowsRefused>) {
    let layer = match folder {
        None => WindowsLayer::NotApplicable,
        // SEAM-14 INV-AUZ-23: a product deny is reported first; the layer is not evaluated for it
        Some(_) if !matches!(product, DecisionEffect::Allow) => WindowsLayer::NotApplicable,
        Some(f) => match windows_layer(f, caller, owner, t) {
            Ok(l) => l,
            Err(why) => {
                let denied = Composed::WindowsDenied {
                    ungranted: GET_RIGHTS,
                };
                return (denied, Some(why));
            }
        },
    };
    (compose(product, layer), None)
}

#[cfg(test)]
#[path = "windows_get_tests.rs"]
mod tests;
