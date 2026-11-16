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
//!    (S4.7 folder ACL slice A) a DeleteObject ([`WindowsRequest::Delete`]) checks `DELETE` on the object's descriptor
//!    OR `FILE_DELETE_CHILD` on its parent container's ([`container_descriptor`], SEAM-14 §3.10 L1504 [PROPOSED]); each
//!    side's refusal at steps 2-4 leaves that side ungranted only, and the group rule applies to both;
//!    (S4.7 folder ACL slice B, SEAM-14 §3.10 L1501 [PROPOSED]) a PutObject, a CopyObject destination or a
//!    CreateMultipartUpload of a new key ([`WindowsRequest::AddFile`]) checks `FILE_ADD_FILE` on its parent container
//!    only; an overwrite checks [`PUT_OVERWRITE_RIGHTS`] (`FILE_WRITE_DATA`) on the object's own descriptor, inherited
//!    with the owner of the version it replaces ([`WindowsRequest::Object`]);
//!    (S4.7 folder ACL slice C, SEAM-14 §3.10 L1500 [PROPOSED]) a delimiter listing of a folder prefix
//!    ([`WindowsRequest::List`]) checks [`FILE_LIST_DIRECTORY`] on that prefix's own container descriptor
//!    ([`container_descriptor`]: its own record at level 0, else the nearest ancestor's at the prefix's level);
//! 6. [`compose`]: a product deny stands first; a Windows deny stands whatever the product allows (INV-AUZ-23).
use nv_stx_auth::AuthError;
use nv_stx_auth::decision::DecisionEffect;
use nv_stx_auth::windows::{DescriptorError, SecurityDescriptor, ace_type, rights};

use crate::access::{AccessOutcome, SidToken, access_check};
use crate::compose::{Composed, WindowsLayer, compose};
use crate::inherit::{InheritFault, OwnerSid, container_descriptor, descriptor_for};
use crate::sid_token::{MappedSid, SidTokenRefused, is_account_sid, sid_token};

/// The right a GetObject or HeadObject requests of the Windows layer.
pub const GET_RIGHTS: u32 = rights::FILE_READ_DATA;

/// (S4.7 folder ACL slice B) `FILE_ADD_FILE`, the container right a new object's creation requests of its parent
/// (MS-DTYP §2.4.3: the same bit as `FILE_WRITE_DATA`, which it means on a directory).
pub const FILE_ADD_FILE: u32 = rights::FILE_WRITE_DATA;

/// (S4.7 folder ACL slice B, SEAM-14 §3.10 L1501 [PROPOSED]) The right an overwrite of an existing object requests of
/// that object's own descriptor: `FILE_WRITE_DATA`.
pub const PUT_OVERWRITE_RIGHTS: u32 = rights::FILE_WRITE_DATA;

/// (S4.7 folder ACL slice C, SEAM-14 §3.10 L1500 [PROPOSED]) `FILE_LIST_DIRECTORY`, the container right a delimiter
/// listing of a folder requests of that folder (MS-DTYP §2.4.3: the same bit as `FILE_READ_DATA`, `0x1`, which it
/// means on a directory).
pub const FILE_LIST_DIRECTORY: u32 = rights::FILE_READ_DATA;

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

/// (S4.7 folder ACL slice A) What a request asks of the Windows layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsRequest {
    /// These rights on the object's own (inherited) descriptor: a GetObject's or HeadObject's [`GET_RIGHTS`].
    Object(u32),
    /// A DeleteObject (current or named version; SEAM-14 §3.10 L1504 [PROPOSED] "DELETE on object or
    /// FILE_DELETE_CHILD on parent"): `DELETE` on the object's descriptor, OR `FILE_DELETE_CHILD` on its parent
    /// container's ([`container_descriptor`] at the object's depth). Each side's refusal (an inherit fault, the group
    /// rule) leaves that side ungranted only; both ungranted deny.
    Delete,
    /// (S4.7 folder ACL slice B, SEAM-14 §3.10 L1501 [PROPOSED] "new key: FILE_ADD_FILE on the parent") A PutObject,
    /// CopyObject destination or CreateMultipartUpload of a key whose head selects no version: [`FILE_ADD_FILE`] on
    /// its parent container's descriptor ([`container_descriptor`] at the object's depth) alone; the object has no
    /// descriptor yet, so its owner plays no part. Its overwrite is [`WindowsRequest::Object`]`(`
    /// [`PUT_OVERWRITE_RIGHTS`]`)`.
    AddFile,
    /// (S4.7 folder ACL slice C, SEAM-14 §3.10 L1500 [PROPOSED] "LIST: FILE_LIST_DIRECTORY on the prefix") A delimiter
    /// listing of prefix `P` (ending in `/`): [`FILE_LIST_DIRECTORY`] on `P`'s own container descriptor
    /// ([`container_descriptor`]): `P`'s own FolderSecurity record when it has one (the folder is the nearest, at
    /// level 0), else the container `P` is below its nearest explicit ancestor (`NearestFolder::depth` levels: the
    /// separators of `P` after that ancestor's prefix). A container's owner is unknown, so no owner plays a part.
    List,
}

impl WindowsRequest {
    /// The bits a deny of this request leaves ungranted (what [`Composed::WindowsDenied`] reports).
    #[must_use]
    pub const fn rights(self) -> u32 {
        match self {
            Self::Object(mask) => mask,
            Self::Delete => rights::DELETE,
            Self::AddFile => FILE_ADD_FILE,
            Self::List => FILE_LIST_DIRECTORY,
        }
    }
}

/// The parsed folder descriptor and the caller's token (or its refusal), shared by both sides of a request.
struct Inputs {
    sd: SecurityDescriptor,
    token: Result<SidToken, WindowsRefused>,
}

fn inputs(
    folder: NearestFolder<'_>,
    caller: Option<&MappedSid<'_>>,
    t: TrustedWindow,
) -> Result<Inputs, WindowsRefused> {
    // SEAM-14 INV-AUZ-25: the stored bytes parse losslessly or the layer refuses
    let sd = SecurityDescriptor::from_self_relative(folder.canonical)
        .map_err(WindowsRefused::Descriptor)?;
    // the token is built first, so an owner who is the caller resolves to its user SID; a refusal is raised after the
    // descriptor, in the layer's order
    Ok(Inputs {
        sd,
        token: token(caller, t),
    })
}

/// Steps 4 and 5 over one side's `effective` descriptor: the group rule, then the access check of `mask`.
fn check(
    effective: &SecurityDescriptor,
    token: &SidToken,
    mask: u32,
) -> Result<AccessOutcome, WindowsRefused> {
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
    access_check(effective, token, mask).map_err(WindowsRefused::Check)
}

/// The object side: `mask` on the object's descriptor inherited at `depth` (steps 2-5).
fn object_side(
    i: &Inputs,
    depth: u32,
    owner: ObjectOwner,
    mask: u32,
) -> Result<AccessOutcome, WindowsRefused> {
    // SEAM-14 INV-AUZ-24: (S4.7 task 3) CREATOR OWNER resolves only to the caller's own SID, valid throughout the
    // window, and only when the caller owns the object; another owner's CREATOR OWNER ACEs are left out; an unknown
    // owner drops the allow and refuses the deny (inherit.rs); CREATOR GROUP stays unresolved
    let owner_sid = match (owner, &i.token) {
        (ObjectOwner::Caller, Ok(caller_token)) => OwnerSid::Known(&caller_token.user),
        (ObjectOwner::Other, _) => OwnerSid::Other,
        // a caller with no token is refused below whatever the descriptor says
        (ObjectOwner::Caller, Err(_)) | (ObjectOwner::Unknown, _) => OwnerSid::Unknown,
    };
    let effective =
        descriptor_for(&i.sd, depth, owner_sid, None).map_err(WindowsRefused::Inherit)?;
    let token = i.token.as_ref().map_err(|e| *e)?;
    check(&effective, token, mask)
}

/// The parent side of a request: `mask` (a DELETE's `FILE_DELETE_CHILD`, a new key's [`FILE_ADD_FILE`]) on the parent
/// container `level` levels below the folder (its owner unknown, [`container_descriptor`]).
fn parent_side(i: &Inputs, level: u32, mask: u32) -> Result<AccessOutcome, WindowsRefused> {
    let effective = container_descriptor(&i.sd, level).map_err(WindowsRefused::Inherit)?;
    let token = i.token.as_ref().map_err(|e| *e)?;
    check(&effective, token, mask)
}

/// The Windows layer of request `req` on an object under `folder`, for the caller whose own mapping is `caller`, of the
/// object whose owner is `owner` relative to that caller (S4.7 task 3), at trusted time `t`.
///
/// For [`WindowsRequest::Delete`] the object's parent is the container `folder.depth` levels below the folder (the
/// folder itself at depth 0). Either side granted allows; otherwise the layer denies with `DELETE` ungranted, or
/// refuses with the object side's reason (the parent side's when the object side was merely denied).
///
/// # Errors
///
/// [`WindowsRefused`]: the caller must deny.
pub fn windows_layer_for(
    folder: NearestFolder<'_>,
    caller: Option<&MappedSid<'_>>,
    owner: ObjectOwner,
    t: TrustedWindow,
    req: WindowsRequest,
) -> Result<WindowsLayer, WindowsRefused> {
    let i = inputs(folder, caller, t)?;
    match req {
        WindowsRequest::Object(mask) => {
            object_side(&i, folder.depth, owner, mask).map(WindowsLayer::Checked)
        }
        WindowsRequest::Delete => {
            // per SEAM-14 §3.10 L1504: DELETE on the object OR FILE_DELETE_CHILD on its parent; each side's refusal counts
            // as that side ungranted only
            let object = object_side(&i, folder.depth, owner, rights::DELETE);
            if object == Ok(AccessOutcome::Allowed) {
                return Ok(WindowsLayer::Checked(AccessOutcome::Allowed));
            }
            let parent = parent_side(&i, folder.depth, rights::FILE_DELETE_CHILD);
            match (object, parent) {
                (_, Ok(AccessOutcome::Allowed)) => {
                    Ok(WindowsLayer::Checked(AccessOutcome::Allowed))
                }
                (Err(why), _) | (Ok(_), Err(why)) => Err(why),
                (Ok(_), Ok(_)) => Ok(WindowsLayer::Checked(AccessOutcome::Denied {
                    ungranted: rights::DELETE,
                })),
            }
        }
        // per SEAM-14 §3.10 L1501: a new key is created in its parent container; the parent's refusal (an inherit fault,
        // the group rule, no token) denies, as the object side's does for an overwrite
        WindowsRequest::AddFile => {
            parent_side(&i, folder.depth, FILE_ADD_FILE).map(WindowsLayer::Checked)
        }
        // per SEAM-14 §3.10 L1500: (S4.7 folder ACL slice C) the listed container itself, `depth` levels below the folder
        // (0: the folder is the listed prefix's own); its refusal (an inherit fault, the group rule, no token) denies
        WindowsRequest::List => {
            parent_side(&i, folder.depth, FILE_LIST_DIRECTORY).map(WindowsLayer::Checked)
        }
    }
}

/// The Windows layer for a GetObject or HeadObject of an object under `folder` ([`windows_layer_for`] of
/// [`GET_RIGHTS`]).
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
    windows_layer_for(folder, caller, owner, t, WindowsRequest::Object(GET_RIGHTS))
}

/// The composed L2 ∧ L3 answer of request `req`. `folder` is `None` when no candidate folder of the key is Present (the
/// layer does not apply); `owner` is the object's owner relative to the caller (S4.7 task 3). A product deny stands
/// first, and the layer is not evaluated for it. A refused layer is [`Composed::WindowsDenied`] with every requested
/// bit ([`WindowsRequest::rights`]) ungranted, so it renders exactly like the layer's own deny; the refusal's reason is
/// returned beside it for the caller's log (this function logs nothing).
#[must_use]
pub fn windows_decide(
    product: DecisionEffect,
    folder: Option<NearestFolder<'_>>,
    caller: Option<&MappedSid<'_>>,
    owner: ObjectOwner,
    t: TrustedWindow,
    req: WindowsRequest,
) -> (Composed, Option<WindowsRefused>) {
    let layer = match folder {
        None => WindowsLayer::NotApplicable,
        // SEAM-14 INV-AUZ-23: a product deny is reported first; the layer is not evaluated for it
        Some(_) if !matches!(product, DecisionEffect::Allow) => WindowsLayer::NotApplicable,
        Some(f) => match windows_layer_for(f, caller, owner, t, req) {
            Ok(l) => l,
            Err(why) => {
                let denied = Composed::WindowsDenied {
                    ungranted: req.rights(),
                };
                return (denied, Some(why));
            }
        },
    };
    (compose(product, layer), None)
}

/// The composed L2 ∧ L3 answer of a GetObject or HeadObject: [`windows_decide`] of
/// [`WindowsRequest::Object`]`(`[`GET_RIGHTS`]`)`, unchanged by the DELETE slice.
#[must_use]
pub fn windows_get(
    product: DecisionEffect,
    folder: Option<NearestFolder<'_>>,
    caller: Option<&MappedSid<'_>>,
    owner: ObjectOwner,
    t: TrustedWindow,
) -> (Composed, Option<WindowsRefused>) {
    windows_decide(
        product,
        folder,
        caller,
        owner,
        t,
        WindowsRequest::Object(GET_RIGHTS),
    )
}

#[cfg(test)]
#[path = "windows_get_tests.rs"]
mod tests;
