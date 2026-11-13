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
                let sid = match substitute(ace.sid(), owner, group) {
                    Some(sid) => sid,
                    None if deny => return Err(InheritFault::UnresolvedDeny),
                    None => continue,
                };
                if deny && sid == well_known::OWNER_RIGHTS && owner.is_none() {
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

#[cfg(test)]
#[path = "inherit_tests.rs"]
mod tests;
