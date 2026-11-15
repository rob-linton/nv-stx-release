//! An object's effective descriptor from its nearest explicit ancestor folder (SEAM-14 §3.14 "Inheritance and
//! freshness", MVP §13 L983: "Inheritance generates entries in a child's descriptor; do not simply intersect every
//! ancestor's permissions on each access"; WP-D3-07, S4.7).
//!
//! S3 folders are prefixes. Only a prefix with a FolderSecurity record (`0x40`) is explicit; the prefixes between it and
//! the object are implicit folders with no descriptor of their own, so each inherits everything from its parent. An
//! object `depth` implicit folders below the explicit one gets, from the folder's DACL, in the folder's order:
//! - every ACE with `OBJECT_INHERIT`, when the object is a direct child (`depth == 0`);
//! - every ACE with `OBJECT_INHERIT` and without `NO_PROPAGATE_INHERIT`, when it is deeper. An implicit subfolder holds
//!   an `OBJECT_INHERIT`-only ACE as inherit-only and passes it on, and `NO_PROPAGATE_INHERIT` stops it at the first
//!   level ([Microsoft ACE inheritance rules](https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-inheritance-rules)).
//!
//! Each inherited ACE is effective on the object: its flags become `INHERITED` only (an object propagates nothing),
//! and its type and mask are kept (the access check maps generic bits). A `CONTAINER_INHERIT`-only ACE never reaches
//! an object.
//!
//! [PROPOSED] (S4.7, XO ruling of 13 November 2026, fail closed):
//! - A null folder DACL gives the object a null DACL: this layer restricts nothing beyond `ACCESS_SYSTEM_SECURITY`,
//!   and product policy still decides (INV-AUZ-23).
//! - A folder DACL with no ACE that reaches the object gives an empty DACL, which grants nothing. Windows would use
//!   the creator token's default DACL; nv-stx has none.
//! - `CREATOR OWNER` and `CREATOR GROUP` are replaced with the object's owner and group when the caller knows them.
//!   An allow ACE whose placeholder cannot be resolved is left out (it grants nothing). A deny ACE whose subject
//!   cannot be resolved (`CREATOR OWNER`, `CREATOR GROUP`, or `OWNER RIGHTS` with no known owner) refuses the
//!   descriptor ([`InheritFault`]), because leaving it out could let the person it names pass.
//! - (S4.7 task 3, the SEAM-14 owner's ruling "compare principals, not SIDs") The Windows layer of a GET computes the
//!   descriptor for one caller, and may know only that the owner is not that caller ([`OwnerSid::Other`]). Then every
//!   `CREATOR OWNER` ACE, allow or deny, is left out, because it names someone who is not this caller; the descriptor
//!   has no owner, so `OWNER RIGHTS` matches nobody (an `OWNER RIGHTS` deny is kept and refuses nothing) and no
//!   implicit owner rights are granted.
//! - The SACL is not inherited here (audit inheritance arrives with the SACL slice).
use nv_stx_auth::windows::{
    Ace, Acl, DescriptorError, SecurityDescriptor, Sid, ace_flags, ace_type, control, well_known,
};

/// Why no effective descriptor can be computed: the caller denies (the Windows layer fails closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InheritFault {
    /// An inherited deny ACE names a subject this object cannot resolve: `CREATOR OWNER` or `OWNER RIGHTS` with no
    /// known owner, or `CREATOR GROUP` with no known group.
    UnresolvedDeny,
    /// The computed descriptor does not encode (for example, over the size bound).
    Descriptor(DescriptorError),
}

/// Whether the folder's ACE reaches an object `depth` implicit folders below it.
const fn reaches_object(flags: u8, depth: u32) -> bool {
    flags & ace_flags::OBJECT_INHERIT != 0
        && (depth == 0 || flags & ace_flags::NO_PROPAGATE_INHERIT == 0)
}

/// The SID an inherited ACE names on the object, or `None` when its placeholder cannot be resolved.
fn substitute(sid: &Sid, owner: Option<&Sid>, group: Option<&Sid>) -> Option<Sid> {
    if *sid == well_known::CREATOR_OWNER {
        owner.copied()
    } else if *sid == well_known::CREATOR_GROUP {
        group.copied()
    } else {
        Some(*sid)
    }
}

/// (S4.7 task 3) What the descriptor's computation knows of the object's owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerSid<'a> {
    /// The owner's SID: `CREATOR OWNER` inherits as it, and it is the descriptor's owner.
    Known(&'a Sid),
    /// Someone other than the subject the descriptor is computed for: `CREATOR OWNER` ACEs are left out and the
    /// descriptor has no owner (module docs).
    Other,
    /// Not known: a `CREATOR OWNER` allow is left out and a deny refuses ([`InheritFault::UnresolvedDeny`]).
    Unknown,
}

/// The effective descriptor of an object `depth` implicit folders below `folder`, whose owner and group are `owner`
/// and `group` when known.
///
/// # Errors
///
/// [`InheritFault`]: the caller must deny.
pub fn object_descriptor(
    folder: &SecurityDescriptor,
    depth: u32,
    owner: Option<&Sid>,
    group: Option<&Sid>,
) -> Result<SecurityDescriptor, InheritFault> {
    descriptor_for(
        folder,
        depth,
        owner.map_or(OwnerSid::Unknown, OwnerSid::Known),
        group,
    )
}

/// [`object_descriptor`] with the owner as an [`OwnerSid`] (S4.7 task 3), so an owner known to be someone else is
/// told apart from an unknown one.
///
/// # Errors
///
/// [`InheritFault`]: the caller must deny.
pub(crate) fn descriptor_for(
    folder: &SecurityDescriptor,
    depth: u32,
    owner_sid: OwnerSid<'_>,
    group: Option<&Sid>,
) -> Result<SecurityDescriptor, InheritFault> {
    let owner = match owner_sid {
        OwnerSid::Known(sid) => Some(sid),
        OwnerSid::Other | OwnerSid::Unknown => None,
    };
    let dacl = match folder.dacl() {
        // SEAM-14 INV-AUZ-24: a null DACL stays null, never empty
        None => None,
        Some(acl) => {
            let mut aces = Vec::new();
            for ace in acl.aces() {
                if !reaches_object(ace.flags(), depth) {
                    continue;
                }
                let deny = ace.ace_type() == ace_type::ACCESS_DENIED;
                // SEAM-14 INV-AUZ-24: (S4.7 task 3) an owner known not to be this subject: CREATOR OWNER names
                // someone else, so the ACE, allow or deny, never reaches this subject
                if owner_sid == OwnerSid::Other && *ace.sid() == well_known::CREATOR_OWNER {
                    continue;
                }
                let sid = match substitute(ace.sid(), owner, group) {
                    Some(sid) => sid,
                    None if deny => return Err(InheritFault::UnresolvedDeny),
                    None => continue,
                };
                // with an owner known to be someone else, the descriptor has no owner and OWNER RIGHTS matches nobody
                if deny && sid == well_known::OWNER_RIGHTS && owner_sid == OwnerSid::Unknown {
                    return Err(InheritFault::UnresolvedDeny);
                }
                aces.push(Ace::new(
                    ace.ace_type(),
                    ace_flags::INHERITED,
                    ace.mask(),
                    sid,
                ));
            }
            Some(Acl::new(aces))
        }
    };
    let control = control::SELF_RELATIVE | control::DACL_PRESENT | control::DACL_AUTO_INHERITED;
    SecurityDescriptor::encode(control, owner, group, None, dacl.as_ref())
        .map_err(InheritFault::Descriptor)
}

/// Whether the folder's ACE is effective on the container `level` levels below it (0: the folder itself).
const fn reaches_container(flags: u8, level: u32) -> bool {
    if level == 0 {
        // the folder's own ACEs: every one that is not inherit-only
        flags & ace_flags::INHERIT_ONLY == 0
    } else {
        flags & ace_flags::CONTAINER_INHERIT != 0
            && (level == 1 || flags & ace_flags::NO_PROPAGATE_INHERIT == 0)
    }
}

/// (S4.7 folder ACL slice A, SEAM-14 §3.10 L1504 [PROPOSED] "DELETE on object or FILE_DELETE_CHILD on parent") The
/// effective descriptor of the container `level` implicit folders below `folder`: an object's parent, whose
/// `FILE_DELETE_CHILD` a DELETE may rest on.
/// - Level 0 is the explicit folder itself: its own ACEs that are not inherit-only, in its order.
/// - At level 1 and below (an implicit subfolder, which has no descriptor of its own): every ACE with
///   `CONTAINER_INHERIT`, effective there (an inherit-only one included: inheritance clears that flag), and one with
///   `NO_PROPAGATE_INHERIT` only at level 1. An `OBJECT_INHERIT`-only ACE never reaches a container's own check
///   ([Microsoft ACE inheritance rules](https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-inheritance-rules)).
///
/// A container's owner and group are not known (an implicit folder has no creator; the explicit folder's owner is not
/// used): an inherited `CREATOR OWNER` or `CREATOR GROUP` allow is left out, and a deny naming one of them, or
/// `OWNER RIGHTS`, refuses ([`InheritFault::UnresolvedDeny`]); the descriptor has no owner, so `OWNER RIGHTS` matches
/// nobody and no implicit owner rights are granted. A null folder DACL gives a null DACL, as [`object_descriptor`].
///
/// # Errors
///
/// [`InheritFault`]: the caller must treat this side as not granted.
pub fn container_descriptor(
    folder: &SecurityDescriptor,
    level: u32,
) -> Result<SecurityDescriptor, InheritFault> {
    let dacl = match folder.dacl() {
        // SEAM-14 INV-AUZ-24: a null DACL stays null, never empty
        None => None,
        Some(acl) => {
            let mut aces = Vec::new();
            for ace in acl.aces() {
                if !reaches_container(ace.flags(), level) {
                    continue;
                }
                let deny = ace.ace_type() == ace_type::ACCESS_DENIED;
                // SEAM-14 INV-AUZ-24: (fail closed) the container's owner and group are unknown
                let sid = match substitute(ace.sid(), None, None) {
                    Some(sid) => sid,
                    None if deny => return Err(InheritFault::UnresolvedDeny),
                    None => continue,
                };
                if deny && sid == well_known::OWNER_RIGHTS {
                    return Err(InheritFault::UnresolvedDeny);
                }
                aces.push(Ace::new(
                    ace.ace_type(),
                    ace_flags::INHERITED,
                    ace.mask(),
                    sid,
                ));
            }
            Some(Acl::new(aces))
        }
    };
    let control = control::SELF_RELATIVE | control::DACL_PRESENT | control::DACL_AUTO_INHERITED;
    SecurityDescriptor::encode(control, None, None, None, dacl.as_ref())
        .map_err(InheritFault::Descriptor)
}

#[cfg(test)]
#[path = "inherit_tests.rs"]
mod tests;
