//! The ordered DACL access check (SEAM-14 §3.14 "Access check details (0.23)").
//!
//! Every rule is [PROPOSED], following MS-DTYP §2.5.3.2 as read, and a qualification item for the reference Windows
//! environment (DEV-3 §9 Q10). This is the Windows layer only: its allow is never a standalone allow, because product
//! policy still applies (INV-AUZ-23, §3.10).

use nv_stx_auth::AuthError;
use nv_stx_auth::windows::{SecurityDescriptor, Sid, ace_flags, ace_type, rights, well_known};

/// The caller's SID token. Its construction (the principal SID, the valid group SIDs, the namespace realm,
/// OD-AUZ-10) belongs to the SID resolver. Every nv-stx caller is authenticated (§3.13), so the token has no
/// anonymous form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidToken {
    /// The principal's SID.
    pub user: Sid,
    /// The principal's valid group SIDs: enabled groups, each matched by allow and deny ACEs alike. The token has no
    /// deny-only form (a Windows deny-only SID matches deny ACEs only); a resolver that needs one makes it a §3.14
    /// change first (S3). The resolver also keeps the well-known SIDs out (S3-SEC-1).
    pub groups: Vec<Sid>,
}

impl SidToken {
    /// Whether `sid` is the token's user or one of its groups: an exact match, never through a well-known SID.
    fn holds(&self, sid: &Sid) -> bool {
        self.user == *sid || self.groups.contains(sid)
    }
}

/// The Windows layer's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessOutcome {
    /// Every requested bit was granted.
    Allowed,
    /// Some requested bits were not granted (after generic mapping).
    Denied {
        /// The mapped requested bits left ungranted: those a deny ACE met, or those no ACE granted.
        ungranted: u32,
    },
}

/// Every bit a request may hold: the matrix's file rights, `ACCESS_SYSTEM_SECURITY` and the four generic bits.
const VALID_REQUEST: u32 = rights::FILE_ALL | rights::ACCESS_SYSTEM_SECURITY | rights::GENERIC_BITS;

/// The owner's implicit rights.
const OWNER_IMPLICIT: u32 = rights::READ_CONTROL | rights::WRITE_DAC;

/// Map the four generic bits through the file generic mapping; every other bit passes through.
#[must_use]
pub fn map_generic(mask: u32) -> u32 {
    rights::FILE_GENERIC_MAPPING
        .iter()
        .filter(|(generic, _)| mask & generic != 0)
        .fold(mask & !rights::GENERIC_BITS, |m, (_, specific)| {
            m | specific
        })
}

/// Whether an effective (not inherit-only) ACE naming `sid` applies to the caller.
fn matches(sid: &Sid, token: &SidToken, is_owner: bool) -> bool {
    if *sid == well_known::CREATOR_OWNER || *sid == well_known::CREATOR_GROUP {
        // inheritance placeholders: nobody, in an effective ACE
        return false;
    }
    if *sid == well_known::OWNER_RIGHTS {
        return is_owner;
    }
    if *sid == well_known::EVERYONE || *sid == well_known::AUTHENTICATED_USERS {
        return true;
    }
    token.holds(sid)
}

/// The ordered access check of `requested` against `sd`'s DACL for `token` (§3.14).
///
/// - A null DACL grants every requested bit except `ACCESS_SYSTEM_SECURITY`.
/// - Otherwise the owner's implicit `READ_CONTROL | WRITE_DAC` are granted first, unless any ACE names
///   `OWNER RIGHTS`. Then the ACEs are walked in stored order, skipping inherit-only ones: an allow ACE grants its
///   mapped bits, and a deny ACE that meets a still-ungranted requested bit denies.
/// - `ACCESS_SYSTEM_SECURITY` is never granted, and no traverse bypass is added.
///
/// # Errors
///
/// [`AuthError::InvalidInput`] for a request of 0, one holding `MAXIMUM_ALLOWED`, or one holding a bit outside the
/// file rights, `ACCESS_SYSTEM_SECURITY` and the generic bits. Such a request is never evaluated.
pub fn access_check(
    sd: &SecurityDescriptor,
    token: &SidToken,
    requested: u32,
) -> Result<AccessOutcome, AuthError> {
    if requested == 0 || requested & !VALID_REQUEST != 0 {
        // MAXIMUM_ALLOWED is outside VALID_REQUEST
        return Err(AuthError::InvalidInput);
    }
    let want = map_generic(requested);
    // §3.14 "Access check details (0.23)", No privilege (the matrix's privileges row): none is granted in M1,
    // so ACCESS_SYSTEM_SECURITY is never granted.
    let never = want & rights::ACCESS_SYSTEM_SECURITY;
    let wanted = want & !rights::ACCESS_SYSTEM_SECURITY;

    // SEAM-14 INV-AUZ-24: a null DACL and an empty DACL are different answers.
    let Some(dacl) = sd.dacl() else {
        // NullDacl: this layer restricts nothing beyond ACCESS_SYSTEM_SECURITY; never a standalone allow (INV-AUZ-23)
        return Ok(outcome(never));
    };

    let is_owner = sd.owner().is_some_and(|owner| token.holds(owner));
    let owner_rights_named = dacl
        .aces()
        .iter()
        .any(|ace| *ace.sid() == well_known::OWNER_RIGHTS);
    let mut granted = if is_owner && !owner_rights_named {
        OWNER_IMPLICIT & wanted
    } else {
        0
    };

    // SEAM-14 INV-AUZ-24: ordered, in stored ACE order; not blanket deny-overrides.
    for ace in dacl.aces() {
        if granted == wanted {
            break;
        }
        if ace.flags() & ace_flags::INHERIT_ONLY != 0 || !matches(ace.sid(), token, is_owner) {
            continue;
        }
        let bits = map_generic(ace.mask()) & wanted & !granted;
        match ace.ace_type() {
            ace_type::ACCESS_ALLOWED => granted |= bits,
            ace_type::ACCESS_DENIED if bits != 0 => {
                return Ok(AccessOutcome::Denied {
                    ungranted: want & !granted,
                });
            }
            // the codec admits no other type in a DACL; a deny meeting nothing denies nothing
            _ => {}
        }
    }
    Ok(outcome((wanted & !granted) | never))
}

fn outcome(ungranted: u32) -> AccessOutcome {
    if ungranted == 0 {
        AccessOutcome::Allowed
    } else {
        AccessOutcome::Denied { ungranted }
    }
}
